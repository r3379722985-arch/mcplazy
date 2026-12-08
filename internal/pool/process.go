package pool

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/r3379722985-arch/mcplazy/internal/config"
	"github.com/r3379722985-arch/mcplazy/internal/jsonrpc"
)

const (
	mcpProtocolVersion = "2024-11-05"
	gracefulExitWait   = 2 * time.Second
	forceKillWait      = 2 * time.Second
)

// Process wraps a single running downstream stdio MCP server.
type Process struct {
	name       string
	cmd        *exec.Cmd
	stdin      io.WriteCloser
	stdoutR    *os.File
	stderrR    *os.File
	writer     *jsonrpc.Writer
	stderrSink io.Writer

	nextID          atomic.Int64
	dead            atomic.Bool
	closedByGateway atomic.Bool
	mu      sync.Mutex
	pending map[int64]chan *jsonrpc.Message
	closed  bool

	closeOnce       sync.Once
	closeStdoutOnce sync.Once
	closeStderrOnce sync.Once

	exited     chan struct{}
	stdoutDone chan struct{}
	stderrDone chan struct{}
	done       chan struct{}

	procMu  sync.Mutex
	ctrl    *procControl
	reaped  bool
	exitErr error
	caps    ServerCapabilities
}

func minimalBaseEnv(hostEnv []string) []string {
	allowed := map[string]bool{
		"PATH": true, "HOME": true, "USER": true, "LANG": true, "LC_ALL": true,
		"TMPDIR": true, "TMP": true, "TEMP": true,
		"SYSTEMROOT": true, "SYSTEMDRIVE": true, "WINDIR": true, "COMSPEC": true, "PATHEXT": true,
		"USERPROFILE": true, "HOMEDRIVE": true, "HOMEPATH": true,
		"APPDATA": true, "LOCALAPPDATA": true, "PROGRAMDATA": true,
		"PROGRAMFILES": true, "PROGRAMFILES(X86)": true, "COMMONPROGRAMFILES": true,
		"OS": true, "NUMBER_OF_PROCESSORS": true,
		"SSL_CERT_FILE": true, "SSL_CERT_DIR": true, "NODE_EXTRA_CA_CERTS": true,
	}
	out := make([]string, 0, len(allowed))
	for _, entry := range hostEnv {
		if eq := strings.IndexByte(entry, '='); eq > 0 {
			if allowed[strings.ToUpper(entry[:eq])] {
				out = append(out, entry)
			}
		}
	}
	return out
}

// mergeEnv merges overrides onto base environment variables without duplicate keys.
func mergeEnv(base []string, overrides map[string]string, inheritAll bool) []string {
	if inheritAll && len(overrides) == 0 {
		return nil
	}
	if !inheritAll {
		base = minimalBaseEnv(base)
	}
	norm := func(k string) string {
		if runtime.GOOS == "windows" {
			return strings.ToUpper(k)
		}
		return k
	}
	index := make(map[string]int, len(base)+len(overrides))
	out := make([]string, 0, len(base)+len(overrides))
	for _, entry := range base {
		if eq := strings.IndexByte(entry, '='); eq > 0 {
			nk := norm(entry[:eq])
			if idx, exists := index[nk]; exists {
				out[idx] = entry
			} else {
				index[nk] = len(out)
				out = append(out, entry)
			}
		}
	}
	for k, v := range overrides {
		nk := norm(k)
		entry := k + "=" + v
		if idx, exists := index[nk]; exists {
			out[idx] = entry
		} else {
			index[nk] = len(out)
			out = append(out, entry)
		}
	}
	return out
}

// StartProcess spawns a downstream MCP server, binds it to a process group / Windows Job Object,
// drains its stderr, and completes the MCP initialize handshake.
func StartProcess(ctx context.Context, name string, cfg config.ServerConfig, stderrSink io.Writer) (*Process, error) {
	cmd := exec.Command(cfg.Command, cfg.Args...)
	configureCmd(cmd)
	cmd.WaitDelay = gracefulExitWait
	if cfg.Dir != "" {
		cmd.Dir = cfg.Dir
	}
	if merged := mergeEnv(os.Environ(), cfg.Env, cfg.InheritEnvEnabled()); merged != nil {
		cmd.Env = merged
	}

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("stdin pipe for %q: %w", name, err)
	}
	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		_ = stdin.Close()
		return nil, fmt.Errorf("stdout pipe for %q: %w", name, err)
	}
	stderrR, stderrW, err := os.Pipe()
	if err != nil {
		_ = stdin.Close()
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		return nil, fmt.Errorf("stderr pipe for %q: %w", name, err)
	}
	cmd.Stdout = stdoutW
	cmd.Stderr = stderrW

	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		_ = stderrR.Close()
		_ = stderrW.Close()
		return nil, fmt.Errorf("start server %q (%s): %w", name, cfg.Command, err)
	}

	// Close parent copies of write ends immediately so EOF triggers as soon as children exit.
	_ = stdoutW.Close()
	_ = stderrW.Close()

	ctrl, ctrlWarn := initProcControl(cmd, cfg.MaxMemoryMB, cfg.MaxProcesses, cfg.MaxCPUPercent)
	if ctrlWarn != "" && stderrSink != nil {
		fmt.Fprintf(stderrSink, "[%s] warning: %s\n", name, ctrlWarn)
	}

	p := &Process{
		name:       name,
		cmd:        cmd,
		stdin:      stdin,
		stdoutR:    stdoutR,
		stderrR:    stderrR,
		writer:     jsonrpc.NewWriter(stdin),
		stderrSink: stderrSink,
		pending:    make(map[int64]chan *jsonrpc.Message),
		exited:     make(chan struct{}),
		stdoutDone: make(chan struct{}),
		stderrDone: make(chan struct{}),
		done:       make(chan struct{}),
		ctrl:       ctrl,
	}

	go p.drainStderr(stderrR)
	go p.readLoop(stdoutR)
	go p.waitExit()
	go p.finalize()

	// Perform MCP initialize handshake within StartupTimeout.
	initCtx, cancel := context.WithTimeout(ctx, cfg.StartupTimeout.Duration)
	defer cancel()

	initParams := map[string]any{
		"protocolVersion": mcpProtocolVersion,
		"capabilities":    map[string]any{},
		"clientInfo": map[string]any{
			"name":    "mcplazy",
			"version": "1.2.0",
		},
	}
	initRes, err := p.Call(initCtx, "initialize", initParams)
	if err != nil {
		p.Close()
		return nil, fmt.Errorf("initialize server %q: %w", name, err)
	}
	p.caps = parseServerCapabilities(initRes)
	if err := p.Notify("notifications/initialized", nil); err != nil {
		p.Close()
		return nil, fmt.Errorf("notify initialized %q: %w", name, err)
	}

	return p, nil
}

func (p *Process) closeStdout() {
	p.closeStdoutOnce.Do(func() {
		if p.stdoutR != nil {
			_ = p.stdoutR.Close()
		}
	})
}

func (p *Process) closeStderr() {
	p.closeStderrOnce.Do(func() {
		if p.stderrR != nil {
			_ = p.stderrR.Close()
		}
	})
}

func (p *Process) drainStderr(r io.Reader) {
	defer func() {
		p.closeStderr()
		close(p.stderrDone)
	}()
	br := bufio.NewReader(r)
	for {
		line, err := br.ReadString('\n')
		if len(line) > 0 && p.stderrSink != nil {
			trimmed := strings.TrimRight(line, "\r\n")
			if trimmed != "" {
				fmt.Fprintf(p.stderrSink, "[%s] %s\n", p.name, trimmed)
			}
		}
		if err != nil {
			return
		}
	}
}

func (p *Process) readLoop(r io.Reader) {
	defer func() {
		p.dead.Store(true)
		p.failAllPending()
		p.closeStdout()
		close(p.stdoutDone)
	}()

	reader := jsonrpc.NewReader(r)
	for {
		msg, err := reader.ReadMessage()
		if err != nil {
			if errors.Is(err, jsonrpc.ErrMalformedJSON) || errors.Is(err, jsonrpc.ErrFrameTooLarge) {
				if p.stderrSink != nil {
					fmt.Fprintf(p.stderrSink, "[%s] ignoring invalid stdout frame: %v\n", p.name, err)
				}
				continue
			}
			return
		}
		if msg.IsRequest() {
			// Respond to server-initiated JSON-RPC requests asynchronously so readLoop never blocks on stdin.
			go p.handleServerRequest(msg)
			continue
		}
		if !msg.IsResponse() {
			// Ignore server-initiated notifications.
			continue
		}
		var id int64
		if err := json.Unmarshal(msg.ID, &id); err != nil {
			continue
		}
		p.mu.Lock()
		ch, ok := p.pending[id]
		if ok {
			delete(p.pending, id)
		}
		p.mu.Unlock()
		if ok {
			ch <- msg
			close(ch)
		}
	}
}

func (p *Process) handleServerRequest(msg *jsonrpc.Message) {
	if p.dead.Load() {
		return
	}
	var resp *jsonrpc.Message
	if msg.Method == "ping" {
		resp, _ = jsonrpc.NewResponse(msg.ID, map[string]any{})
	} else {
		resp = jsonrpc.NewErrorResponse(msg.ID, jsonrpc.CodeMethodNotFound, fmt.Sprintf("client does not support server request %q", msg.Method))
	}
	if resp != nil {
		_ = p.writer.WriteMessage(resp)
	}
}

func (p *Process) waitExit() {
	waitErr := p.cmd.Wait()
	p.procMu.Lock()
	p.reaped = true
	p.exitErr = waitErr
	p.procMu.Unlock()
	close(p.exited)
}

func (p *Process) finalize() {
	<-p.exited

	// Allow briefly for buffered pipe output to drain after the parent process exits.
	// If pipes stay open (e.g. a detached grandchild inherited them), kill the tree so cleanup never hangs.
	pipesClosed := make(chan struct{})
	go func() {
		<-p.stdoutDone
		<-p.stderrDone
		close(pipesClosed)
	}()

	drainTimer := time.NewTimer(200 * time.Millisecond)
	select {
	case <-pipesClosed:
		drainTimer.Stop()
	case <-drainTimer.C:
		p.dead.Store(true)
		p.failAllPending()
		p.procMu.Lock()
		if p.ctrl != nil {
			p.ctrl.killTree(p.cmd, true)
		}
		p.procMu.Unlock()

		killTimer := time.NewTimer(forceKillWait)
		select {
		case <-pipesClosed:
			killTimer.Stop()
		case <-killTimer.C:
			p.closeStdout()
			p.closeStderr()
			<-pipesClosed
		}
	}

	p.procMu.Lock()
	if p.ctrl != nil {
		p.ctrl.close()
	}
	p.procMu.Unlock()
	close(p.done)
}

func (p *Process) failAllPending() {
	p.mu.Lock()
	p.closed = true
	pending := p.pending
	p.pending = make(map[int64]chan *jsonrpc.Message)
	p.mu.Unlock()

	for _, ch := range pending {
		close(ch)
	}
}

// Call sends a JSON-RPC request with an internally remapped monotonic ID and waits for the response.
func (p *Process) Call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	id := p.nextID.Add(1)
	rawID, _ := json.Marshal(id)

	var rawParams json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return nil, err
		}
		rawParams = b
	}

	ch := make(chan *jsonrpc.Message, 1)
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, fmt.Errorf("server %q process is closed", p.name)
	}
	p.pending[id] = ch
	p.mu.Unlock()

	msg := &jsonrpc.Message{
		JSONRPC: jsonrpc.Version,
		ID:      rawID,
		Method:  method,
		Params:  rawParams,
	}
	if err := p.writer.WriteMessage(msg); err != nil {
		p.mu.Lock()
		delete(p.pending, id)
		p.mu.Unlock()
		return nil, fmt.Errorf("write to %q: %w", p.name, err)
	}

	select {
	case resp, ok := <-ch:
		if !ok || resp == nil {
			return nil, fmt.Errorf("server %q exited before responding to %s", p.name, method)
		}
		if resp.Error != nil {
			return nil, resp.Error
		}
		return resp.Result, nil
	case <-ctx.Done():
		p.mu.Lock()
		delete(p.pending, id)
		p.mu.Unlock()
		// Per MCP cancellation spec, notify downstream stdio server (never cancel initialize).
		if method != "initialize" && !p.dead.Load() {
			reason := ctx.Err().Error()
			go func(reqID int64, r string) {
				_ = p.Notify("notifications/cancelled", map[string]any{
					"requestId": reqID,
					"reason":    r,
				})
			}(id, reason)
		}
		return nil, fmt.Errorf("call %s.%s timed out: %w", p.name, method, ctx.Err())
	}
}

// Notify sends a JSON-RPC notification (no ID, no response expected).
func (p *Process) Notify(method string, params any) error {
	var rawParams json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return err
		}
		rawParams = b
	}
	return p.writer.WriteMessage(&jsonrpc.Message{
		JSONRPC: jsonrpc.Version,
		Method:  method,
		Params:  rawParams,
	})
}

// Capabilities returns the MCP capabilities advertised by the server during initialize.
func (p *Process) Capabilities() ServerCapabilities {
	return p.caps
}

// Done returns a channel that is closed when the child process and its pipes have fully exited.
func (p *Process) Done() <-chan struct{} {
	return p.done
}

// Alive reports whether the child process stdout loop is still active.
func (p *Process) Alive() bool {
	return !p.dead.Load()
}

// ClosedByGateway reports whether Close() was explicitly initiated by the gateway.
func (p *Process) ClosedByGateway() bool {
	return p.closedByGateway.Load()
}

// MemoryBytes returns the current resident memory footprint (RSS / Working Set) in bytes, or 0 if unavailable.
func (p *Process) MemoryBytes() uint64 {
	if p.dead.Load() {
		return 0
	}
	p.procMu.Lock()
	defer p.procMu.Unlock()
	if p.reaped || p.ctrl == nil {
		return 0
	}
	return p.ctrl.memoryBytes(p.cmd)
}

// Close gracefully closes stdin and waits briefly before force-killing the entire process tree.
// It is guaranteed to return within a bounded timeout even if a detached grandchild holds pipes.
func (p *Process) Close() {
	p.closeOnce.Do(func() {
		p.closedByGateway.Store(true)
		_ = p.stdin.Close()
		graceTimer := time.NewTimer(gracefulExitWait)
		select {
		case <-p.done:
			graceTimer.Stop()
			return
		case <-graceTimer.C:
			p.procMu.Lock()
			if p.ctrl != nil {
				p.ctrl.killTree(p.cmd, p.reaped)
			}
			p.procMu.Unlock()
		}

		forceTimer := time.NewTimer(forceKillWait)
		select {
		case <-p.done:
			forceTimer.Stop()
			return
		case <-forceTimer.C:
			p.dead.Store(true)
			p.failAllPending()
			p.closeStdout()
			p.closeStderr()
			p.procMu.Lock()
			if p.ctrl != nil {
				p.ctrl.close()
			}
			p.procMu.Unlock()
		}
	})
}
