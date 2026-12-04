package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/r3379722985-arch/mcplazy/internal/catalog"
	"github.com/r3379722985-arch/mcplazy/internal/config"
	"github.com/r3379722985-arch/mcplazy/internal/guard"
	"github.com/r3379722985-arch/mcplazy/internal/jsonrpc"
	"github.com/r3379722985-arch/mcplazy/internal/pool"
)

const (
	ServerName      = "mcplazy"
	ServerVersion   = "0.7.9"
	ProtocolVersion = "2024-11-05"
	maxListPages    = 100
)

type metaToolDef struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema"`
}

var metaTools = []metaToolDef{
	{
		Name:        "list_servers",
		Description: "List all configured MCP servers, their descriptions, process states, and cached tool counts without starting any server.",
		InputSchema: json.RawMessage(`{"type":"object","properties":{},"additionalProperties":false}`),
	},
	{
		Name:        "search_tools",
		Description: "Search cached tools across MCP servers by keyword (strict multi-term AND match). Set include_schema=true to retrieve full inputSchema on demand.",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"query":{"type":"string","description":"Search keywords (empty lists all cached tools)"},"server":{"type":"string","description":"Optional server name filter"},"include_schema":{"type":"boolean","description":"Include full inputSchema in results"},"refresh":{"type":"boolean","description":"Force cold-start and refresh tool list from downstream server(s)"},"limit":{"type":"integer","description":"Max results to return (default 20)"}},"additionalProperties":false}`),
	},
	{
		Name:        "invoke_tool",
		Description: "Invoke a tool on a downstream MCP server, cold-starting the server on demand if stopped.",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"server":{"type":"string","description":"Target MCP server name"},"tool":{"type":"string","description":"Target tool name"},"arguments":{"type":"object","description":"Tool arguments object"}},"required":["server","tool"],"additionalProperties":false}`),
	},
	{
		Name:        "stop_server",
		Description: "Immediately stop a running downstream MCP server to free memory. Pass server=\"*\" to stop all running servers.",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"server":{"type":"string","description":"Target MCP server name, or \"*\" to stop all running servers"}},"required":["server"],"additionalProperties":false}`),
	},
	{
		Name:        "reload_config",
		Description: "Hot-reload configuration from disk without restarting the gateway, updating server policies and stopping removed or changed servers.",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string","description":"Optional config path override (defaults to startup -config path)"}},"additionalProperties":false}`),
	},
	{
		Name:        "gateway_stats",
		Description: "Return downstream process states, RSS memory usage, cold-start/reap counters, and estimated context tokens saved.",
		InputSchema: json.RawMessage(`{"type":"object","properties":{},"additionalProperties":false}`),
	},
}

// Gateway serves the upstream MCP stdio protocol and routes calls to the lazy process pool.
type Gateway struct {
	reloadMu sync.Mutex
	cfgMu    sync.RWMutex
	cfgPath string
	cfg     *config.Config
	pool    *pool.Pool
	catalog *catalog.Catalog
	guard     *guard.Tracker
	loops     *guard.LoopDetector
	events    *eventLog
	logs      *logBuffer
	hub       *uiHub
	closeOnce sync.Once
	closeCh   chan struct{}
	startedAt time.Time
}

// New constructs a Gateway with its process pool and tool catalog.
func New(cfg *config.Config, stderrSink io.Writer) *Gateway {
	return NewWithConfigPath(cfg, "", stderrSink)
}

// NewWithConfigPath constructs a Gateway and remembers the config path for runtime hot-reloading.
func NewWithConfigPath(cfg *config.Config, cfgPath string, stderrSink io.Writer) *Gateway {
	metaBytes, _ := json.Marshal(metaTools)
	tags := extractTags(cfg)
	hub := newUIHub()
	logBuf := newLogBuffer(stderrSink, defaultLogCapacity, hub.Notify)
	cat := catalog.New(cfg.CachePath, tags, len(metaBytes), logBuf)
	cat.Prune(
		func(server string) bool {
			sc, ok := cfg.Servers[server]
			return ok && !sc.Disabled
		},
		func(server, tool string) bool {
			sc, ok := cfg.Servers[server]
			return ok && !sc.Disabled && sc.IsToolAllowed(tool)
		},
	)
	p := pool.New(cfg, logBuf)
	p.SetOnChange(hub.Notify)
	return &Gateway{
		cfgPath:   cfgPath,
		cfg:       cfg,
		pool:      p,
		catalog:   cat,
		guard:     &guard.Tracker{},
		loops:     guard.NewLoopDetector(),
		events:    newEventLog(defaultEventCapacity, hub.Notify),
		logs:      logBuf,
		hub:       hub,
		closeCh:   make(chan struct{}),
		startedAt: time.Now().UTC(),
	}
}

func extractTags(cfg *config.Config) map[string][]string {
	tags := make(map[string][]string, len(cfg.Servers))
	for name, sc := range cfg.Servers {
		tags[name] = sc.Tags
	}
	return tags
}

func (g *Gateway) getServerConfig(name string) (config.ServerConfig, string, bool) {
	g.cfgMu.RLock()
	defer g.cfgMu.RUnlock()
	sc, ok := g.cfg.Servers[name]
	return sc, g.cfg.SpillDir, ok
}

func (g *Gateway) getLoopConfig() (int, time.Duration) {
	g.cfgMu.RLock()
	defer g.cfgMu.RUnlock()
	return g.cfg.LoopThreshold, g.cfg.LoopWindow.Duration
}

// Pool exposes the underlying process pool.
func (g *Gateway) Pool() *pool.Pool { return g.pool }

// Catalog exposes the underlying tool catalog.
func (g *Gateway) Catalog() *catalog.Catalog { return g.catalog }

// Close shuts down all downstream processes and active UI streams cleanly.
func (g *Gateway) Close() {
	g.closeOnce.Do(func() {
		close(g.closeCh)
		g.hub.Close()
	})
	g.pool.Close()
	g.logs.Flush()
}

// ReloadConfig reloads configuration from disk and hot-applies changes to pool and catalog.
func (g *Gateway) ReloadConfig(overridePath string) (added, updated, removed []string, err error) {
	g.reloadMu.Lock()
	defer g.reloadMu.Unlock()
	return g.reloadConfigLocked(overridePath, true)
}

func (g *Gateway) reloadConfigLocked(overridePath string, recordEvent bool) (added, updated, removed []string, err error) {
	g.cfgMu.RLock()
	target := g.cfgPath
	g.cfgMu.RUnlock()
	if overridePath != "" {
		target = overridePath
	}
	if target == "" {
		return nil, nil, nil, errors.New("no config path configured for reload")
	}

	newCfg, err := config.Load(target)
	if err != nil {
		if recordEvent {
			g.events.Record(Event{
				Kind:    "reload",
				Status:  "error",
				Message: err.Error(),
			})
		}
		return nil, nil, nil, err
	}

	g.cfgMu.Lock()
	g.cfg = newCfg
	if overridePath != "" {
		g.cfgPath = overridePath
	}
	g.cfgMu.Unlock()

	added, updated, removed = g.pool.Reload(newCfg)
	g.loops.Reset()

	g.catalog.SetCachePath(newCfg.CachePath)
	g.catalog.SetServerTags(extractTags(newCfg))
	changed := g.catalog.Prune(
		func(server string) bool {
			sc, ok := newCfg.Servers[server]
			return ok && !sc.Disabled
		},
		func(server, tool string) bool {
			sc, ok := newCfg.Servers[server]
			return ok && !sc.Disabled && sc.IsToolAllowed(tool)
		},
	)
	// Invalidate cached schemas for reconfigured servers so updated binaries are re-discovered cleanly.
	for _, srv := range updated {
		if g.catalog.RemoveServer(srv) {
			changed = true
		}
	}
	if changed {
		_ = g.catalog.Save()
	}

	if recordEvent {
		g.events.Record(Event{
			Kind:    "reload",
			Status:  "ok",
			Message: fmt.Sprintf("added=%d updated=%d removed=%d", len(added), len(updated), len(removed)),
		})
	} else {
		g.hub.Notify()
	}
	return added, updated, removed, nil
}

// SyncAll cold-starts each enabled server once, caches its tools/list, and immediately stops it.
func (g *Gateway) SyncAll(ctx context.Context) (map[string]int, error) {
	counts := make(map[string]int)
	var firstErr error
	for _, name := range g.pool.ServerNames() {
		if ctx.Err() != nil {
			if firstErr == nil {
				firstErr = ctx.Err()
			}
			break
		}
		n, err := g.refreshServer(ctx, name)
		g.pool.StopServer(name)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		counts[name] = n
	}
	status := "ok"
	msg := fmt.Sprintf("synced %d server(s)", len(counts))
	if firstErr != nil {
		status = "error"
		msg = firstErr.Error()
	}
	g.events.Record(Event{
		Kind:    "sync",
		Server:  "*",
		Status:  status,
		Message: msg,
	})
	return counts, firstErr
}

// SyncAllLive refreshes cached tools for all enabled servers without killing already-running or keepWarm servers.
func (g *Gateway) SyncAllLive(ctx context.Context) (map[string]int, map[string]string) {
	start := time.Now()
	counts := make(map[string]int)
	errs := make(map[string]string)
	for _, name := range g.pool.ServerNames() {
		if ctx.Err() != nil {
			errs[name] = ctx.Err().Error()
			break
		}
		wasRunning := g.pool.IsRunning(name)
		n, err := g.refreshServer(ctx, name)
		if !wasRunning {
			g.pool.StopIfIdle(name)
		}
		if err != nil {
			errs[name] = err.Error()
			continue
		}
		counts[name] = n
	}
	status := "ok"
	msg := fmt.Sprintf("synced %d server(s)", len(counts))
	if len(errs) > 0 {
		if len(counts) == 0 {
			status = "error"
		}
		msg = fmt.Sprintf("synced %d server(s), %d failed", len(counts), len(errs))
	}
	g.events.Record(Event{
		Kind:       "sync",
		Server:     "*",
		Status:     status,
		DurationMs: time.Since(start).Milliseconds(),
		Message:    msg,
	})
	return counts, errs
}

// SyncServer refreshes cached tools for a single server, stopping it afterward if it was previously stopped.
func (g *Gateway) SyncServer(ctx context.Context, server string) (int, error) {
	start := time.Now()
	wasRunning := g.pool.IsRunning(server)
	n, err := g.refreshServer(ctx, server)
	if !wasRunning {
		g.pool.StopIfIdle(server)
	}
	ev := Event{
		Kind:       "sync",
		Server:     server,
		DurationMs: time.Since(start).Milliseconds(),
	}
	if err != nil {
		ev.Status = "error"
		ev.Message = err.Error()
	} else {
		ev.Status = "ok"
		ev.Message = fmt.Sprintf("%d tools cached", n)
	}
	g.events.Record(ev)
	return n, err
}

// StopServer stops one server (or "*" for all) and resets its circuit breaker.
func (g *Gateway) StopServer(server string) ([]string, error) {
	if server == "*" {
		names := g.pool.ServerNames()
		for _, name := range names {
			g.pool.StopServer(name)
		}
		g.events.Record(Event{
			Kind:    "stop",
			Server:  "*",
			Status:  "ok",
			Message: fmt.Sprintf("stopped %d server(s)", len(names)),
		})
		return names, nil
	}
	sc, _, ok := g.getServerConfig(server)
	if !ok || sc.Disabled {
		return nil, fmt.Errorf("unknown or disabled server %q", server)
	}
	g.pool.StopServer(server)
	g.events.Record(Event{
		Kind:   "stop",
		Server: server,
		Status: "ok",
	})
	return []string{server}, nil
}

// ServeStdio reads JSON-RPC 2.0 requests from in and writes responses to out until EOF or ctx cancel.
// Closing in (EOF) cancels all in-flight requests so the gateway exits promptly.
func (g *Gateway) ServeStdio(ctx context.Context, in io.Reader, out io.Writer) error {
	serveCtx, serveCancel := context.WithCancel(ctx)
	defer serveCancel()

	reader := jsonrpc.NewReader(in)
	writer := jsonrpc.NewWriter(out)

	type readResult struct {
		msg *jsonrpc.Message
		err error
	}
	msgCh := make(chan readResult)
	go func() {
		defer close(msgCh)
		for {
			msg, err := reader.ReadMessage()
			select {
			case msgCh <- readResult{msg: msg, err: err}:
			case <-serveCtx.Done():
				return
			}
			if err != nil && !errors.Is(err, jsonrpc.ErrMalformedJSON) && !errors.Is(err, jsonrpc.ErrFrameTooLarge) {
				return
			}
		}
	}()

	type cancelEntry struct {
		seq    uint64
		cancel context.CancelFunc
	}
	var inFlightMu sync.Mutex
	var inFlightSeq uint64
	inFlight := make(map[string]cancelEntry)
	registerCancel := func(rawID json.RawMessage, cancel context.CancelFunc) (string, uint64) {
		key := canonicalIDKey(rawID)
		if key == "" {
			return "", 0
		}
		inFlightMu.Lock()
		inFlightSeq++
		seq := inFlightSeq
		inFlight[key] = cancelEntry{seq: seq, cancel: cancel}
		inFlightMu.Unlock()
		return key, seq
	}
	unregisterCancel := func(key string, seq uint64) {
		if key == "" {
			return
		}
		inFlightMu.Lock()
		if cur, ok := inFlight[key]; ok && cur.seq == seq {
			delete(inFlight, key)
		}
		inFlightMu.Unlock()
	}
	cancelByID := func(rawID json.RawMessage) {
		key := canonicalIDKey(rawID)
		if key == "" {
			return
		}
		inFlightMu.Lock()
		entry := inFlight[key]
		inFlightMu.Unlock()
		if entry.cancel != nil {
			entry.cancel()
		}
	}

	var wg sync.WaitGroup
	defer func() {
		serveCancel()
		wg.Wait()
	}()

	for {
		select {
		case <-serveCtx.Done():
			return ctx.Err()
		case res, ok := <-msgCh:
			if !ok {
				return nil
			}
			if res.err != nil {
				if errors.Is(res.err, io.EOF) {
					return nil
				}
				if errors.Is(res.err, jsonrpc.ErrMalformedJSON) || errors.Is(res.err, jsonrpc.ErrFrameTooLarge) {
					resp := jsonrpc.NewErrorResponse(nil, jsonrpc.CodeParseError, res.err.Error())
					_ = writer.WriteMessage(resp)
					continue
				}
				return res.err
			}
			if res.msg.IsNotification() {
				if res.msg.Method == "notifications/cancelled" {
					if reqID, ok := extractCancelledRequestID(res.msg.Params); ok {
						cancelByID(reqID)
					}
				}
				continue
			}
			if res.msg.IsResponse() {
				continue
			}

			reqCtx := serveCtx
			var reqCancel context.CancelFunc
			var idKey string
			var idSeq uint64
			if res.msg.Method != "initialize" {
				reqCtx, reqCancel = context.WithCancel(serveCtx)
				idKey, idSeq = registerCancel(res.msg.ID, reqCancel)
			}

			wg.Add(1)
			go func(m *jsonrpc.Message, rCtx context.Context, rCancel context.CancelFunc, key string, seq uint64) {
				defer wg.Done()
				if rCancel != nil {
					defer func() {
						unregisterCancel(key, seq)
						rCancel()
					}()
				}
				resp := g.HandleMessage(rCtx, m)
				if resp != nil && rCtx.Err() == nil && serveCtx.Err() == nil {
					_ = writer.WriteMessage(resp)
				}
			}(res.msg, reqCtx, reqCancel, idKey, idSeq)
		}
	}
}

// HandleMessage dispatches a single upstream JSON-RPC 2.0 request.
func (g *Gateway) HandleMessage(ctx context.Context, msg *jsonrpc.Message) *jsonrpc.Message {
	switch msg.Method {
	case "initialize":
		result := map[string]any{
			"protocolVersion": ProtocolVersion,
			"capabilities": map[string]any{
				"tools": map[string]any{},
			},
			"serverInfo": map[string]any{
				"name":    ServerName,
				"version": ServerVersion,
			},
		}
		resp, _ := jsonrpc.NewResponse(msg.ID, result)
		return resp

	case "ping":
		resp, _ := jsonrpc.NewResponse(msg.ID, map[string]any{})
		return resp

	case "tools/list":
		resp, _ := jsonrpc.NewResponse(msg.ID, map[string]any{
			"tools": metaTools,
		})
		return resp

	case "resources/list":
		resp, _ := jsonrpc.NewResponse(msg.ID, map[string]any{
			"resources": []any{},
		})
		return resp

	case "prompts/list":
		resp, _ := jsonrpc.NewResponse(msg.ID, map[string]any{
			"prompts": []any{},
		})
		return resp

	case "tools/call":
		return g.handleToolCall(ctx, msg)

	case "":
		return jsonrpc.NewErrorResponse(msg.ID, jsonrpc.CodeInvalidRequest, "missing jsonrpc method")

	default:
		return jsonrpc.NewErrorResponse(msg.ID, jsonrpc.CodeMethodNotFound, fmt.Sprintf("method %q not supported", msg.Method))
	}
}

type callToolParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

func (g *Gateway) handleToolCall(ctx context.Context, msg *jsonrpc.Message) *jsonrpc.Message {
	var p callToolParams
	if err := json.Unmarshal(msg.Params, &p); err != nil {
		return jsonrpc.NewErrorResponse(msg.ID, jsonrpc.CodeInvalidParams, "invalid tools/call params: "+err.Error())
	}

	switch p.Name {
	case "list_servers":
		return g.toolListServers(msg.ID)
	case "search_tools":
		return g.toolSearchTools(ctx, msg.ID, p.Arguments)
	case "invoke_tool":
		return g.toolInvokeTool(ctx, msg.ID, p.Arguments)
	case "stop_server":
		return g.toolStopServer(msg.ID, p.Arguments)
	case "reload_config":
		return g.toolReloadConfig(msg.ID, p.Arguments)
	case "gateway_stats":
		return g.toolGatewayStats(msg.ID)
	default:
		return jsonrpc.NewErrorResponse(msg.ID, jsonrpc.CodeInvalidParams, fmt.Sprintf("unknown meta-tool %q", p.Name))
	}
}

func (g *Gateway) toolListServers(id json.RawMessage) *jsonrpc.Message {
	stats := g.pool.Stats()
	type item struct {
		Name         string            `json:"name"`
		Transport    string            `json:"transport"`
		Description  string            `json:"description,omitempty"`
		Tags         []string          `json:"tags,omitempty"`
		State        pool.ServerState  `json:"state"`
		CircuitState pool.CircuitState `json:"circuit_state"`
		KeepWarm     bool              `json:"keep_warm,omitempty"`
		CachedTools  int               `json:"cached_tools"`
	}
	items := make([]item, 0, len(stats))
	for _, st := range stats {
		sc, _, ok := g.getServerConfig(st.Name)
		if !ok || sc.Disabled {
			continue
		}
		items = append(items, item{
			Name:         st.Name,
			Transport:    st.Transport,
			Description:  sc.Description,
			Tags:         sc.Tags,
			State:        st.State,
			CircuitState: st.CircuitState,
			KeepWarm:     sc.KeepWarm,
			CachedTools:  g.catalog.ToolCount(st.Name),
		})
	}
	return textToolResult(id, items, false)
}

func (g *Gateway) toolSearchTools(ctx context.Context, id json.RawMessage, rawArgs json.RawMessage) *jsonrpc.Message {
	var args struct {
		Query         string `json:"query"`
		Server        string `json:"server"`
		IncludeSchema bool   `json:"include_schema"`
		Refresh       bool   `json:"refresh"`
		Limit         int    `json:"limit"`
	}
	trimmed := bytes.TrimSpace(rawArgs)
	if len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
		if err := json.Unmarshal(trimmed, &args); err != nil {
			return jsonrpc.NewErrorResponse(id, jsonrpc.CodeInvalidParams, "invalid search_tools arguments: "+err.Error())
		}
	}

	if args.Refresh {
		targets := g.pool.ServerNames()
		if args.Server != "" {
			targets = []string{args.Server}
		}
		for _, srv := range targets {
			wasRunning := g.pool.IsRunning(srv)
			if _, err := g.refreshServer(ctx, srv); err != nil {
				if !wasRunning {
					g.pool.StopIfIdle(srv)
				}
				if args.Server != "" {
					return textToolResult(id, map[string]string{"error": err.Error()}, true)
				}
				continue
			}
			if !wasRunning {
				g.pool.StopIfIdle(srv)
			}
		}
	} else if args.Server != "" {
		if !g.catalog.HasServer(args.Server) {
			wasRunning := g.pool.IsRunning(args.Server)
			_, err := g.refreshServer(ctx, args.Server)
			if !wasRunning {
				g.pool.StopIfIdle(args.Server)
			}
			if err != nil {
				return textToolResult(id, map[string]string{"error": err.Error()}, true)
			}
		}
	} else {
		// Auto-discover any uncached server once and stop non-keepWarm servers if still idle.
		for _, srv := range g.pool.ServerNames() {
			if !g.catalog.HasServer(srv) {
				wasRunning := g.pool.IsRunning(srv)
				_, _ = g.refreshServer(ctx, srv)
				if !wasRunning {
					g.pool.StopIfIdle(srv)
				}
			}
		}
	}

	results := g.catalog.Search(args.Query, args.Server, args.IncludeSchema, args.Limit)
	return textToolResult(id, results, false)
}

// InvokeOutcome holds the structured result of a full-pipeline downstream tool invocation.
type InvokeOutcome struct {
	OK            bool            `json:"ok"`
	Status        string          `json:"status"`
	DurationMs    int64           `json:"duration_ms"`
	Redactions    int             `json:"redactions,omitempty"`
	Spilled       bool            `json:"spilled,omitempty"`
	SpillPath     string          `json:"spill_path,omitempty"`
	Result        json.RawMessage `json:"result,omitempty"`
	Error         string          `json:"error,omitempty"`
	InvalidParams bool            `json:"-"`
}

// InvokeTool runs a downstream tool call through the complete gateway pipeline:
// policy -> normalization -> zero-cold-start schema check -> loop detector -> pool -> output guard -> event log.
func (g *Gateway) InvokeTool(ctx context.Context, server, tool string, rawArguments json.RawMessage) InvokeOutcome {
	start := time.Now()
	sc, spillDir, ok := g.getServerConfig(server)
	if !ok || sc.Disabled {
		return InvokeOutcome{
			Status:     "error",
			DurationMs: time.Since(start).Milliseconds(),
			Error:      fmt.Sprintf("unknown or disabled server %q", server),
		}
	}
	if !sc.IsToolAllowed(tool) {
		msg := fmt.Sprintf("tool %q is blocked by policy on server %q", tool, server)
		dur := time.Since(start).Milliseconds()
		var ap, aj string
		var at bool
		if norm, nErr := normalizeToolArguments(rawArguments); nErr == nil {
			ap, aj, at = formatArgsCapture(norm)
		}
		g.events.Record(Event{
			Kind:          "invoke",
			Server:        server,
			Tool:          tool,
			Status:        "policy_blocked",
			DurationMs:    dur,
			ArgsPreview:   ap,
			ArgsJSON:      aj,
			ArgsTruncated: at,
			Message:       msg,
		})
		return InvokeOutcome{Status: "policy_blocked", DurationMs: dur, Error: msg}
	}

	normalizedArgs, err := normalizeToolArguments(rawArguments)
	if err != nil {
		return InvokeOutcome{
			Status:        "error",
			DurationMs:    time.Since(start).Milliseconds(),
			Error:         err.Error(),
			InvalidParams: true,
		}
	}
	argsPreview, argsJSON, argsTrunc := formatArgsCapture(normalizedArgs)

	// Zero-cold-start pre-flight validation against cached inputSchema before waking the process.
	if sc.ValidateArgsEnabled() {
		if cachedTool, found := g.catalog.GetTool(server, tool); found && len(cachedTool.InputSchema) > 0 {
			if vErr := guard.ValidateArguments(cachedTool.InputSchema, normalizedArgs); vErr != nil {
				g.guard.RecordValidationReject()
				dur := time.Since(start).Milliseconds()
				g.events.Record(Event{
					Kind:        "invoke",
					Server:      server,
					Tool:        tool,
					Status:      "validation_rejected",
					DurationMs:  dur,
					ArgsPreview:   argsPreview,
					ArgsJSON:      argsJSON,
					ArgsTruncated: argsTrunc,
					Message:     vErr.Error(),
				})
				return InvokeOutcome{Status: "validation_rejected", DurationMs: dur, Error: vErr.Error()}
			}
		}
	}

	loopThreshold, loopWindow := g.getLoopConfig()
	if lErr := g.loops.Check(server, tool, normalizedArgs, loopThreshold, loopWindow); lErr != nil {
		g.guard.RecordLoopBlock()
		dur := time.Since(start).Milliseconds()
		g.events.Record(Event{
			Kind:        "invoke",
			Server:      server,
			Tool:        tool,
			Status:      "loop_blocked",
			DurationMs:  dur,
			ArgsPreview:   argsPreview,
			ArgsJSON:      argsJSON,
			ArgsTruncated: argsTrunc,
			Message:     lErr.Error(),
		})
		return InvokeOutcome{Status: "loop_blocked", DurationMs: dur, Error: lErr.Error()}
	}

	downstreamParams := map[string]any{
		"name":      tool,
		"arguments": normalizedArgs,
	}
	rawResult, err := g.pool.Call(ctx, server, "tools/call", downstreamParams)
	if err != nil {
		dur := time.Since(start).Milliseconds()
		g.events.Record(Event{
			Kind:        "invoke",
			Server:      server,
			Tool:        tool,
			Status:      "error",
			DurationMs:  dur,
			ArgsPreview:   argsPreview,
			ArgsJSON:      argsJSON,
			ArgsTruncated: argsTrunc,
			Message:     err.Error(),
		})
		return InvokeOutcome{Status: "error", DurationMs: dur, Error: err.Error()}
	}

	if len(bytes.TrimSpace(rawResult)) == 0 {
		rawResult = json.RawMessage(`{"content":[]}`)
	}

	maxBytes := sc.MaxResultBytes
	if maxBytes < 0 {
		maxBytes = 0
	}
	rep := guard.ProcessOutput(rawResult, guard.OutputOptions{
		RedactSecrets:  sc.RedactSecretsEnabled(),
		MaxResultBytes: maxBytes,
		SpillDir:       spillDir,
		Server:         server,
		Tool:           tool,
	})
	g.guard.RecordRedactions(rep.Redactions)
	if rep.Spilled {
		g.guard.RecordSpill(rep.OriginalBytes)
	}
	dur := time.Since(start).Milliseconds()
	g.events.Record(Event{
		Kind:          "invoke",
		Server:        server,
		Tool:          tool,
		Status:        "ok",
		DurationMs:    dur,
		Redactions:    rep.Redactions,
		Spilled:       rep.Spilled,
		SpillPath:     rep.SpillPath,
		ArgsPreview:   argsPreview,
		ArgsJSON:      argsJSON,
		ArgsTruncated: argsTrunc,
		ResultPreview: formatResultPreview(rep.Result),
	})

	return InvokeOutcome{
		OK:         true,
		Status:     "ok",
		DurationMs: dur,
		Redactions: rep.Redactions,
		Spilled:    rep.Spilled,
		SpillPath:  rep.SpillPath,
		Result:     rep.Result,
	}
}

func (g *Gateway) toolInvokeTool(ctx context.Context, id json.RawMessage, rawArgs json.RawMessage) *jsonrpc.Message {
	var args struct {
		Server    string          `json:"server"`
		Tool      string          `json:"tool"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return jsonrpc.NewErrorResponse(id, jsonrpc.CodeInvalidParams, "invalid invoke_tool arguments: "+err.Error())
	}
	if args.Server == "" || args.Tool == "" {
		return jsonrpc.NewErrorResponse(id, jsonrpc.CodeInvalidParams, "invoke_tool requires both server and tool")
	}

	out := g.InvokeTool(ctx, args.Server, args.Tool, args.Arguments)
	if out.InvalidParams {
		return jsonrpc.NewErrorResponse(id, jsonrpc.CodeInvalidParams, out.Error)
	}
	if !out.OK {
		return textToolResult(id, map[string]string{"error": out.Error}, true)
	}
	return &jsonrpc.Message{
		JSONRPC: jsonrpc.Version,
		ID:      id,
		Result:  out.Result,
	}
}

func normalizeToolArguments(raw json.RawMessage) (json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return json.RawMessage(`{}`), nil
	}
	// Unwrap double-encoded JSON object strings sometimes emitted by LLMs.
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return nil, fmt.Errorf("invalid arguments string: %w", err)
		}
		sTrim := bytes.TrimSpace([]byte(s))
		if len(sTrim) == 0 {
			return json.RawMessage(`{}`), nil
		}
		trimmed = sTrim
	}
	if trimmed[0] != '{' || !json.Valid(trimmed) {
		return nil, errors.New("invoke_tool arguments must be a JSON object")
	}
	return json.RawMessage(trimmed), nil
}

func formatArgsCapture(normalized json.RawMessage) (preview string, full string, truncated bool) {
	trimmed := bytes.TrimSpace(normalized)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("{}")) {
		return "", "{}", false
	}
	redactedBytes, _ := guard.RedactJSON(trimmed)
	redacted := string(redactedBytes)
	preview = truncateRunes(redacted, 140)
	if utf8.RuneCountInString(redacted) > 4096 {
		return preview, "", true
	}
	return preview, redacted, false
}

func formatResultPreview(raw json.RawMessage) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return ""
	}
	var tr struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	}
	if err := json.Unmarshal(trimmed, &tr); err == nil && len(tr.Content) == 1 && tr.Content[0].Type == "text" {
		return truncateRunes(tr.Content[0].Text, 1024)
	}
	return truncateRunes(string(trimmed), 1024)
}

func (g *Gateway) toolStopServer(id json.RawMessage, rawArgs json.RawMessage) *jsonrpc.Message {
	var args struct {
		Server string `json:"server"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return jsonrpc.NewErrorResponse(id, jsonrpc.CodeInvalidParams, "invalid stop_server arguments: "+err.Error())
	}
	if args.Server == "" {
		return jsonrpc.NewErrorResponse(id, jsonrpc.CodeInvalidParams, "stop_server requires server")
	}
	stopped, err := g.StopServer(args.Server)
	if err != nil {
		return textToolResult(id, map[string]string{"error": err.Error()}, true)
	}
	if args.Server == "*" {
		return textToolResult(id, map[string]any{"stopped": stopped}, false)
	}
	return textToolResult(id, map[string]any{"server": args.Server, "state": pool.StateStopped}, false)
}

func (g *Gateway) toolReloadConfig(id json.RawMessage, rawArgs json.RawMessage) *jsonrpc.Message {
	var args struct {
		Path string `json:"path"`
	}
	trimmed := bytes.TrimSpace(rawArgs)
	if len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
		if err := json.Unmarshal(trimmed, &args); err != nil {
			return jsonrpc.NewErrorResponse(id, jsonrpc.CodeInvalidParams, "invalid reload_config arguments: "+err.Error())
		}
	}

	added, updated, removed, err := g.ReloadConfig(args.Path)
	if err != nil {
		return textToolResult(id, map[string]string{"error": err.Error()}, true)
	}
	return textToolResult(id, map[string]any{
		"reloaded": true,
		"added":    added,
		"updated":  updated,
		"removed":  removed,
	}, false)
}

func (g *Gateway) toolGatewayStats(id json.RawMessage) *jsonrpc.Message {
	payload := map[string]any{
		"servers": g.pool.Stats(),
		"tokens":  g.catalog.TokenSavings(),
		"guard":   g.guard.Snapshot(),
	}
	return textToolResult(id, payload, false)
}

func (g *Gateway) refreshServer(ctx context.Context, server string) (int, error) {
	sc, _, ok := g.getServerConfig(server)
	if !ok || sc.Disabled {
		return 0, fmt.Errorf("unknown or disabled server %q", server)
	}

	allTools := make([]catalog.Tool, 0)
	seenCursors := make(map[string]struct{})
	cursor := ""

	for page := 0; page < maxListPages; page++ {
		params := map[string]any{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		raw, err := g.pool.Call(ctx, server, "tools/list", params)
		if err != nil {
			return 0, fmt.Errorf("tools/list on %q: %w", server, err)
		}
		var resp struct {
			Tools      []catalog.Tool `json:"tools"`
			NextCursor string         `json:"nextCursor"`
		}
		if err := json.Unmarshal(raw, &resp); err != nil {
			return 0, fmt.Errorf("parse tools/list from %q: %w", server, err)
		}
		for _, t := range resp.Tools {
			if sc.IsToolAllowed(t.Name) {
				allTools = append(allTools, t)
			}
		}
		if resp.NextCursor == "" {
			break
		}
		if _, dup := seenCursors[resp.NextCursor]; dup {
			break
		}
		seenCursors[resp.NextCursor] = struct{}{}
		cursor = resp.NextCursor
	}

	if err := g.catalog.UpdateServer(server, allTools); err != nil {
		return 0, err
	}
	return len(allTools), nil
}

func textToolResult(id json.RawMessage, payload any, isError bool) *jsonrpc.Message {
	b, _ := jsonrpc.MarshalNoEscape(payload)
	res := map[string]any{
		"content": []map[string]any{
			{
				"type": "text",
				"text": string(b),
			},
		},
		"isError": isError,
	}
	msg, _ := jsonrpc.NewResponse(id, res)
	return msg
}

func canonicalIDKey(rawID json.RawMessage) string {
	trimmed := bytes.TrimSpace(rawID)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return ""
	}
	return string(trimmed)
}

func extractCancelledRequestID(params json.RawMessage) (json.RawMessage, bool) {
	if len(bytes.TrimSpace(params)) == 0 {
		return nil, false
	}
	var p struct {
		RequestID json.RawMessage `json:"requestId"`
	}
	if err := json.Unmarshal(params, &p); err != nil {
		return nil, false
	}
	trimmed := bytes.TrimSpace(p.RequestID)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, false
	}
	return trimmed, true
}
