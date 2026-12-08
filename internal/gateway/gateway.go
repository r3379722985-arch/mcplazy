package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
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
	ServerVersion   = "1.2.0"
	ProtocolVersion = "2024-11-05"
	maxListPages    = 100
)

// SupportedProtocolVersions lists legacy stateful (2024-11-05..2025-11-25) and stateless (2026-07-28) MCP revisions.
var SupportedProtocolVersions = []string{
	"2024-11-05",
	"2025-03-26",
	"2025-06-18",
	"2025-11-25",
	"2026-07-28",
}

const gatewayInstructions = "mcplazy is a lazy-loading MCP gateway. Call list_servers to see available downstream servers, search_tools (with include_schema=true) to inspect matching tool schemas on demand, and invoke_tool to execute a downstream tool."

type toolAnnotations struct {
	Title           string `json:"title,omitempty"`
	ReadOnlyHint    bool   `json:"readOnlyHint"`
	DestructiveHint bool   `json:"destructiveHint"`
	IdempotentHint  bool   `json:"idempotentHint"`
	OpenWorldHint   bool   `json:"openWorldHint"`
}

type metaToolDef struct {
	Name        string           `json:"name"`
	Title       string           `json:"title,omitempty"`
	Description string           `json:"description"`
	InputSchema json.RawMessage  `json:"inputSchema"`
	Annotations *toolAnnotations `json:"annotations,omitempty"`
}

var metaTools = []metaToolDef{
	{
		Name:        "list_servers",
		Title:       "List MCP Servers",
		Description: "List all configured MCP servers, their descriptions, process states, and cached tool counts without starting any server.",
		InputSchema: json.RawMessage(`{"type":"object","properties":{},"additionalProperties":false}`),
		Annotations: &toolAnnotations{
			Title:           "List MCP Servers",
			ReadOnlyHint:    true,
			DestructiveHint: false,
			IdempotentHint:  true,
			OpenWorldHint:   false,
		},
	},
	{
		Name:        "search_tools",
		Title:       "Search Cached MCP Tools",
		Description: "Search cached tools across MCP servers by keyword (strict multi-term AND match). Set include_schema=true to retrieve full inputSchema on demand.",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"query":{"type":"string","description":"Search keywords (empty lists all cached tools)"},"server":{"type":"string","description":"Optional server name filter"},"include_schema":{"type":"boolean","description":"Include full inputSchema in results"},"refresh":{"type":"boolean","description":"Force cold-start and refresh tool list from downstream server(s)"},"limit":{"type":"integer","description":"Max results to return (default 20)"}},"additionalProperties":false}`),
		Annotations: &toolAnnotations{
			Title:           "Search Cached MCP Tools",
			ReadOnlyHint:    true,
			DestructiveHint: false,
			IdempotentHint:  true,
			OpenWorldHint:   false,
		},
	},
	{
		Name:        "invoke_tool",
		Title:       "Invoke Downstream MCP Tool",
		Description: "Invoke a tool on a downstream MCP server, cold-starting the server on demand if stopped.",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"server":{"type":"string","description":"Target MCP server name"},"tool":{"type":"string","description":"Target tool name"},"arguments":{"type":"object","description":"Tool arguments object"}},"required":["server","tool"],"additionalProperties":false}`),
		Annotations: &toolAnnotations{
			Title:           "Invoke Downstream MCP Tool",
			ReadOnlyHint:    false,
			DestructiveHint: true,
			IdempotentHint:  false,
			OpenWorldHint:   true,
		},
	},
	{
		Name:        "stop_server",
		Title:       "Stop Downstream MCP Server",
		Description: "Immediately stop a running downstream MCP server to free memory. Pass server=\"*\" to stop all running servers.",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"server":{"type":"string","description":"Target MCP server name, or \"*\" to stop all running servers"}},"required":["server"],"additionalProperties":false}`),
		Annotations: &toolAnnotations{
			Title:           "Stop Downstream MCP Server",
			ReadOnlyHint:    false,
			DestructiveHint: false,
			IdempotentHint:  true,
			OpenWorldHint:   false,
		},
	},
	{
		Name:        "reload_config",
		Title:       "Reload Gateway Configuration",
		Description: "Hot-reload the startup configuration file from disk without restarting the gateway, updating server policies and stopping removed or changed servers.",
		InputSchema: json.RawMessage(`{"type":"object","properties":{},"additionalProperties":false}`),
		Annotations: &toolAnnotations{
			Title:           "Reload Gateway Configuration",
			ReadOnlyHint:    false,
			DestructiveHint: false,
			IdempotentHint:  true,
			OpenWorldHint:   false,
		},
	},
	{
		Name:        "gateway_stats",
		Title:       "Get Gateway Runtime Stats",
		Description: "Return downstream process states, RSS memory usage, cold-start/reap counters, and estimated context tokens saved.",
		InputSchema: json.RawMessage(`{"type":"object","properties":{},"additionalProperties":false}`),
		Annotations: &toolAnnotations{
			Title:           "Get Gateway Runtime Stats",
			ReadOnlyHint:    true,
			DestructiveHint: false,
			IdempotentHint:  true,
			OpenWorldHint:   false,
		},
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
	rates     *guard.RateLimiter
	approvals *ApprovalManager
	cache     *ResultCache
	auditMu   sync.RWMutex
	auditPath string
	audit     *guard.AuditLogger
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
	events := newEventLog(defaultEventCapacity, hub.Notify)
	gw := &Gateway{
		cfgPath:   cfgPath,
		cfg:       cfg,
		pool:      p,
		catalog:   cat,
		guard:     &guard.Tracker{},
		loops:     guard.NewLoopDetector(),
		rates:     guard.NewRateLimiter(),
		approvals: newApprovalManager(hub.Notify),
		cache:     newResultCache(),
		events:    events,
		logs:      logBuf,
		hub:       hub,
		closeCh:   make(chan struct{}),
		startedAt: time.Now().UTC(),
	}
	gw.configureAuditLogger(cfg.AuditLogPath, cfg.AuditMaxSizeMB)
	events.SetOnRecord(gw.appendAuditEvent)
	return gw
}

func (g *Gateway) configureAuditLogger(logPath string, maxSizeMB int) {
	clean := strings.TrimSpace(logPath)
	if maxSizeMB < 0 {
		maxSizeMB = 0
	}
	key := fmt.Sprintf("%s#%d", clean, maxSizeMB)
	g.auditMu.RLock()
	same := key == g.auditPath && (clean == "" || g.audit != nil)
	g.auditMu.RUnlock()
	if same {
		return
	}
	if clean == "" {
		g.auditMu.Lock()
		g.auditPath = ""
		g.audit = nil
		g.auditMu.Unlock()
		return
	}
	al, err := guard.NewAuditLoggerWithOptions(clean, guard.AuditOptions{
		MaxSizeBytes: int64(maxSizeMB) * 1024 * 1024,
	})
	if err != nil {
		fmt.Fprintf(g.logs, "[mcplazy] warning: failed to initialize auditLogPath %q: %v\n", clean, err)
		return
	}
	g.auditMu.Lock()
	g.auditPath = key
	g.audit = al
	g.auditMu.Unlock()
}

func (g *Gateway) appendAuditEvent(ev Event) {
	g.auditMu.RLock()
	al := g.audit
	g.auditMu.RUnlock()
	if al == nil {
		return
	}
	if err := al.Append(guard.AuditEntry{
		Time:        ev.Time.UTC().Format(time.RFC3339Nano),
		Kind:        ev.Kind,
		Profile:     ev.Profile,
		Server:      ev.Server,
		Tool:        ev.Tool,
		ToolHash:    ev.ToolHash,
		Status:      ev.Status,
		DurationMs:  ev.DurationMs,
		Redactions:  ev.Redactions,
		Cached:      ev.Cached,
		ArgsPreview: ev.ArgsPreview,
		Message:     ev.Message,
	}); err != nil {
		fmt.Fprintf(g.logs, "[mcplazy] warning: failed to write audit log: %v\n", err)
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

func (g *Gateway) getApprovalTimeout() time.Duration {
	g.cfgMu.RLock()
	defer g.cfgMu.RUnlock()
	if g.cfg != nil && g.cfg.ApprovalTimeout.Duration > 0 {
		return g.cfg.ApprovalTimeout.Duration
	}
	return config.DefaultApprovalTimeout
}

// PendingApprovals returns currently parked HITL approval requests.
func (g *Gateway) PendingApprovals() []PendingApproval {
	return g.approvals.Pending()
}

// DecideApproval resolves a parked HITL approval request (allow=true/false, optional editedArgs JSON).
func (g *Gateway) DecideApproval(id string, allow bool, reason string, editedArgs json.RawMessage) error {
	return g.approvals.Decide(id, allow, reason, editedArgs)
}

// CacheStats returns read-only result cache and Single-Flight coalescing metrics.
func (g *Gateway) CacheStats() CacheStats {
	return g.cache.Snapshot()
}

// ExportTypeScript generates Code Mode TypeScript (.d.ts) definitions for cached tools (optionally filtered by server/profile).
func (g *Gateway) ExportTypeScript(serverFilter, profileName string) (string, error) {
	var hasProf bool
	var prof config.ProfileConfig
	if strings.TrimSpace(profileName) != "" {
		g.cfgMu.RLock()
		if g.cfg != nil {
			prof, hasProf = g.cfg.Profiles[strings.TrimSpace(profileName)]
		}
		g.cfgMu.RUnlock()
		if !hasProf {
			return "", fmt.Errorf("unknown profile %q", profileName)
		}
	}
	tools := g.catalog.ListTools(serverFilter, func(srv, tool string) bool {
		sc, _, ok := g.getServerConfig(srv)
		if !ok || sc.Disabled || !sc.IsToolAllowed(tool) {
			return false
		}
		if hasProf {
			if !prof.AllowsServer(srv) || !prof.IsToolAllowed(tool) {
				return false
			}
		}
		return true
	})
	return catalog.GenerateTypeScript(tools), nil
}

// Pool exposes the underlying process pool.
func (g *Gateway) Pool() *pool.Pool { return g.pool }

// Catalog exposes the underlying tool catalog.
func (g *Gateway) Catalog() *catalog.Catalog { return g.catalog }

// Close shuts down all downstream processes and active UI streams cleanly.
func (g *Gateway) Close() {
	g.closeOnce.Do(func() {
		close(g.closeCh)
		g.approvals.Close()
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
	g.rates.Reset()
	g.cache.InvalidateAll()
	g.configureAuditLogger(newCfg.AuditLogPath, newCfg.AuditMaxSizeMB)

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
		n, err := g.refreshServerWithMode(ctx, name, true)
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

// ApproveServerPins trusts and re-pins the currently cached tool definitions for a server.
func (g *Gateway) ApproveServerPins(server string) (int, error) {
	sc, _, ok := g.getServerConfig(server)
	if !ok || sc.Disabled {
		return 0, fmt.Errorf("unknown or disabled server %q", server)
	}
	n, err := g.catalog.ApproveServerPins(server)
	if err != nil {
		return 0, err
	}
	g.events.Record(Event{
		Kind:    "config",
		Server:  server,
		Status:  "ok",
		Message: fmt.Sprintf("approved and pinned %d tool(s)", n),
	})
	return n, nil
}

// StopServer stops one server (or "*" for all) and resets its circuit breaker.
func (g *Gateway) StopServer(server string) ([]string, error) {
	if server == "*" {
		names := g.pool.ServerNames()
		for _, name := range names {
			g.pool.StopServer(name)
		}
		g.cache.InvalidateAll()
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
	g.cache.InvalidateServer(server)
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
		negotiated := negotiateProtocolVersion(msg.Params)
		result := map[string]any{
			"protocolVersion": negotiated,
			"capabilities": map[string]any{
				"tools":     map[string]any{},
				"resources": map[string]any{},
				"prompts":   map[string]any{},
			},
			"serverInfo": map[string]any{
				"name":    ServerName,
				"version": ServerVersion,
			},
			"instructions": gatewayInstructions,
		}
		resp, _ := jsonrpc.NewResponse(msg.ID, result)
		return resp

	case "server/discover":
		result := map[string]any{
			"supportedVersions": SupportedProtocolVersions,
			"capabilities": map[string]any{
				"tools":     map[string]any{},
				"resources": map[string]any{},
				"prompts":   map[string]any{},
			},
			"serverInfo": map[string]any{
				"name":    ServerName,
				"version": ServerVersion,
			},
			"instructions": gatewayInstructions,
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
		return g.handleResourcesList(ctx, msg.ID)

	case "resources/templates/list":
		return g.handleResourceTemplatesList(ctx, msg.ID)

	case "resources/read":
		return g.handleResourcesRead(ctx, msg)

	case "prompts/list":
		return g.handlePromptsList(ctx, msg.ID)

	case "prompts/get":
		return g.handlePromptsGet(ctx, msg)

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
		return g.toolListServers(ctx, msg.ID)
	case "search_tools":
		return g.toolSearchTools(ctx, msg.ID, p.Arguments)
	case "invoke_tool":
		return g.toolInvokeTool(ctx, msg.ID, p.Arguments)
	case "stop_server":
		return g.toolStopServer(ctx, msg.ID, p.Arguments)
	case "reload_config":
		return g.toolReloadConfig(ctx, msg.ID, p.Arguments)
	case "gateway_stats":
		return g.toolGatewayStats(ctx, msg.ID)
	default:
		return jsonrpc.NewErrorResponse(msg.ID, jsonrpc.CodeInvalidParams, fmt.Sprintf("unknown meta-tool %q", p.Name))
	}
}

func (g *Gateway) toolListServers(ctx context.Context, id json.RawMessage) *jsonrpc.Message {
	pName, prof, hasProf, profValid := g.resolveProfile(ctx)
	if hasProf && !profValid {
		return textToolResult(id, map[string]string{"error": fmt.Sprintf("unknown profile %q", pName)}, true)
	}
	stats := g.pool.Stats()
	type item struct {
		Name         string            `json:"name"`
		Transport    string            `json:"transport"`
		Description  string            `json:"description,omitempty"`
		Tags         []string          `json:"tags,omitempty"`
		State        pool.ServerState  `json:"state"`
		CircuitState pool.CircuitState `json:"circuit_state"`
		KeepWarm     bool              `json:"keep_warm,omitempty"`
		CachedTools     int               `json:"cached_tools"`
		CachedResources int               `json:"cached_resources,omitempty"`
		CachedPrompts   int               `json:"cached_prompts,omitempty"`
	}
	items := make([]item, 0, len(stats))
	for _, st := range stats {
		sc, _, ok := g.getServerConfig(st.Name)
		if !ok || sc.Disabled {
			continue
		}
		if hasProf && !prof.AllowsServer(st.Name) {
			continue
		}
		toolCnt := g.catalog.ToolCount(st.Name)
		if hasProf {
			toolCnt = len(g.catalog.ListTools(st.Name, func(_, toolName string) bool {
				return prof.IsToolAllowed(toolName)
			}))
		}
		items = append(items, item{
			Name:            st.Name,
			Transport:       st.Transport,
			Description:     sc.Description,
			Tags:            sc.Tags,
			State:           st.State,
			CircuitState:    st.CircuitState,
			KeepWarm:        sc.KeepWarm,
			CachedTools:     toolCnt,
			CachedResources: g.catalog.ResourceCount(st.Name),
			CachedPrompts:   g.catalog.PromptCount(st.Name),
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

	pName, prof, hasProf, profValid := g.resolveProfile(ctx)
	if hasProf && !profValid {
		return textToolResult(id, map[string]string{"error": fmt.Sprintf("unknown profile %q", pName)}, true)
	}
	if hasProf && args.Server != "" && !prof.AllowsServer(args.Server) {
		return textToolResult(id, []catalog.SearchResult{}, false)
	}

	if args.Refresh {
		targets := g.pool.ServerNames()
		if args.Server != "" {
			targets = []string{args.Server}
		}
		if hasProf {
			filtered := targets[:0]
			for _, srv := range targets {
				if prof.AllowsServer(srv) {
					filtered = append(filtered, srv)
				}
			}
			targets = filtered
		}
		for _, srv := range targets {
			if ctx.Err() != nil {
				break
			}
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
			if ctx.Err() != nil {
				break
			}
			if hasProf && !prof.AllowsServer(srv) {
				continue
			}
			if !g.catalog.HasServer(srv) {
				wasRunning := g.pool.IsRunning(srv)
				_, _ = g.refreshServer(ctx, srv)
				if !wasRunning {
					g.pool.StopIfIdle(srv)
				}
			}
		}
	}

	var results []catalog.SearchResult
	if hasProf {
		rawRes := g.catalog.SearchReadOnly(args.Query, args.Server, args.IncludeSchema, 100000)
		filtered := make([]catalog.SearchResult, 0, len(rawRes))
		for _, r := range rawRes {
			if prof.AllowsServer(r.Server) && prof.IsToolAllowed(r.Name) {
				filtered = append(filtered, r)
			}
		}
		lim := args.Limit
		if lim <= 0 {
			lim = 20
		}
		if len(filtered) > lim {
			filtered = filtered[:lim]
		}
		if args.IncludeSchema {
			g.catalog.RecordLoaded(filtered)
		}
		results = filtered
	} else {
		results = g.catalog.Search(args.Query, args.Server, args.IncludeSchema, args.Limit)
	}
	for i := range results {
		if sc, _, ok := g.getServerConfig(results[i].Server); ok {
			results[i].Quarantined = sc.PinToolsEnabled() && results[i].PinStatus != "pinned"
		}
	}
	return textToolResult(id, results, false)
}

// InvokeOutcome holds the structured result of a full-pipeline downstream tool invocation.
type InvokeOutcome struct {
	OK            bool            `json:"ok"`
	Status        string          `json:"status"`
	DurationMs    int64           `json:"duration_ms"`
	Redactions    int             `json:"redactions,omitempty"`
	Cached        bool            `json:"cached,omitempty"`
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
	profileName, prof, hasProf, profValid := g.resolveProfile(ctx)
	if hasProf && !profValid {
		return InvokeOutcome{
			Status:     "error",
			DurationMs: time.Since(start).Milliseconds(),
			Error:      fmt.Sprintf("unknown profile %q", profileName),
		}
	}
	sc, spillDir, ok := g.getServerConfig(server)
	if !ok || sc.Disabled {
		return InvokeOutcome{
			Status:     "error",
			DurationMs: time.Since(start).Milliseconds(),
			Error:      fmt.Sprintf("unknown or disabled server %q", server),
		}
	}
	if hasProf && !prof.AllowsServer(server) {
		msg := fmt.Sprintf("server %q is not permitted in profile %q", server, profileName)
		dur := time.Since(start).Milliseconds()
		g.events.Record(Event{
			Kind:       "invoke",
			Profile:    profileName,
			Server:     server,
			Tool:       tool,
			Status:     "policy_blocked",
			DurationMs: dur,
			Message:    msg,
		})
		return InvokeOutcome{Status: "policy_blocked", DurationMs: dur, Error: msg}
	}
	if !sc.IsToolAllowed(tool) || (hasProf && !prof.IsToolAllowed(tool)) {
		msg := fmt.Sprintf("tool %q is blocked by policy on server %q", tool, server)
		dur := time.Since(start).Milliseconds()
		var ap, aj string
		var at bool
		if norm, nErr := normalizeToolArguments(rawArguments); nErr == nil {
			ap, aj, at = formatArgsCapture(norm)
		}
		g.events.Record(Event{
			Kind:          "invoke",
			Profile:       profileName,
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

	cachedTool, cachedFound := g.catalog.GetTool(server, tool)
	toolHash := ""
	if cachedFound && len(cachedTool.SHA256) >= 12 {
		toolHash = cachedTool.SHA256[:12]
	}

	// Anti-rug-pull pin enforcement: fail closed for uncached, drifted, or quarantined tools.
	if sc.PinToolsEnabled() && (!cachedFound || cachedTool.Quarantined || cachedTool.PinStatus != "pinned") {
		g.guard.RecordPinBlock()
		dur := time.Since(start).Milliseconds()
		reason := "not_pinned"
		if cachedFound && cachedTool.PinStatus != "" {
			reason = cachedTool.PinStatus
		}
		msg := fmt.Sprintf("tool %q on server %q is blocked by pinTools (%s); review and pin via -sync or /api/servers/pin", tool, server, reason)
		g.events.Record(Event{
			Kind:          "invoke",
			Profile:       profileName,
			Server:        server,
			Tool:          tool,
			ToolHash:      toolHash,
			Status:        "pin_blocked",
			DurationMs:    dur,
			ArgsPreview:   argsPreview,
			ArgsJSON:      argsJSON,
			ArgsTruncated: argsTrunc,
			Message:       msg,
		})
		return InvokeOutcome{Status: "pin_blocked", DurationMs: dur, Error: msg}
	}

	// Optional static tool-poisoning fail-closed gate (blocks unscanned or warned tools).
	if sc.BlockPoisonedToolsEnabled() && (!cachedFound || len(cachedTool.Warnings) > 0) {
		g.guard.RecordPoisonBlock()
		dur := time.Since(start).Milliseconds()
		msg := fmt.Sprintf("tool %q on server %q has not been scanned yet; run search_tools or -sync first", tool, server)
		if cachedFound {
			msg = fmt.Sprintf("tool %q on server %q blocked by poisoning scanner (%s)", tool, server, strings.Join(cachedTool.Warnings, ", "))
		}
		g.events.Record(Event{
			Kind:          "invoke",
			Profile:       profileName,
			Server:        server,
			Tool:          tool,
			ToolHash:      toolHash,
			Status:        "poison_blocked",
			DurationMs:    dur,
			ArgsPreview:   argsPreview,
			ArgsJSON:      argsJSON,
			ArgsTruncated: argsTrunc,
			Message:       msg,
		})
		return InvokeOutcome{Status: "poison_blocked", DurationMs: dur, Error: msg}
	}

	// Outbound argument DLP: prevent prompt-injected secret exfiltration before waking downstream server.
	if sc.BlockSecretArgsEnabled() {
		if secretKinds := guard.DetectSecretsJSON(normalizedArgs); len(secretKinds) > 0 {
			g.guard.RecordSecretArgBlock()
			dur := time.Since(start).Milliseconds()
			msg := fmt.Sprintf("outbound secret detected in arguments (%s); call to %s.%s blocked before execution", strings.Join(secretKinds, ", "), server, tool)
			g.events.Record(Event{
				Kind:          "invoke",
				Profile:       profileName,
				Server:        server,
				Tool:          tool,
				ToolHash:      toolHash,
				Status:        "secret_arg_blocked",
				DurationMs:    dur,
				ArgsPreview:   argsPreview,
				ArgsJSON:      argsJSON,
				ArgsTruncated: argsTrunc,
				Message:       msg,
			})
			return InvokeOutcome{Status: "secret_arg_blocked", DurationMs: dur, Error: msg}
		}
	}

	// Path-jail sandbox: prevent directory traversal (../) and symlink escapes outside allowedPaths.
	if len(sc.AllowedPaths) > 0 {
		if pErr := guard.ValidateAllowedPaths(sc.AllowedPaths, sc.Dir, normalizedArgs); pErr != nil {
			g.guard.RecordPathBlock()
			dur := time.Since(start).Milliseconds()
			g.events.Record(Event{
				Kind:          "invoke",
				Profile:       profileName,
				Server:        server,
				Tool:          tool,
				ToolHash:      toolHash,
				Status:        "path_blocked",
				DurationMs:    dur,
				ArgsPreview:   argsPreview,
				ArgsJSON:      argsJSON,
				ArgsTruncated: argsTrunc,
				Message:       pErr.Error(),
			})
			return InvokeOutcome{Status: "path_blocked", DurationMs: dur, Error: pErr.Error()}
		}
	}

	// Zero-cold-start pre-flight validation against cached inputSchema before waking the process.
	if sc.ValidateArgsEnabled() && cachedFound && len(cachedTool.InputSchema) > 0 {
		if vErr := guard.ValidateArguments(cachedTool.InputSchema, normalizedArgs); vErr != nil {
			g.guard.RecordValidationReject()
			dur := time.Since(start).Milliseconds()
			g.events.Record(Event{
				Kind:          "invoke",
				Profile:       profileName,
				Server:        server,
				Tool:          tool,
				ToolHash:      toolHash,
				Status:        "validation_rejected",
				DurationMs:    dur,
				ArgsPreview:   argsPreview,
				ArgsJSON:      argsJSON,
				ArgsTruncated: argsTrunc,
				Message:       vErr.Error(),
			})
			return InvokeOutcome{Status: "validation_rejected", DurationMs: dur, Error: vErr.Error()}
		}
	}

	// Per-server token-bucket rate limiter (blocks runaway calls with varying args at zero cold-start).
	if sc.RateLimitPerMin > 0 {
		if rErr := g.rates.Allow(server, sc.RateLimitPerMin, sc.RateLimitBurst); rErr != nil {
			g.guard.RecordRateLimitBlock()
			dur := time.Since(start).Milliseconds()
			g.events.Record(Event{
				Kind:          "invoke",
				Profile:       profileName,
				Server:        server,
				Tool:          tool,
				ToolHash:      toolHash,
				Status:        "rate_limited",
				DurationMs:    dur,
				ArgsPreview:   argsPreview,
				ArgsJSON:      argsJSON,
				ArgsTruncated: argsTrunc,
				Message:       rErr.Error(),
			})
			return InvokeOutcome{Status: "rate_limited", DurationMs: dur, Error: rErr.Error()}
		}
	}

	loopThreshold, loopWindow := g.getLoopConfig()
	if lErr := g.loops.Check(server, tool, normalizedArgs, loopThreshold, loopWindow); lErr != nil {
		g.guard.RecordLoopBlock()
		dur := time.Since(start).Milliseconds()
		g.events.Record(Event{
			Kind:        "invoke",
			Profile:     profileName,
			Server:      server,
			Tool:        tool,
			ToolHash:    toolHash,
			Status:      "loop_blocked",
			DurationMs:  dur,
			ArgsPreview:   argsPreview,
			ArgsJSON:      argsJSON,
			ArgsTruncated: argsTrunc,
			Message:     lErr.Error(),
		})
		return InvokeOutcome{Status: "loop_blocked", DurationMs: dur, Error: lErr.Error()}
	}

	// Three-state policy HITL approval gate (allow / ask / deny): park goroutine until operator decides.
	needsApproval := sc.RequiresApproval(tool) || (hasProf && prof.RequiresApproval(tool))
	if needsApproval {
		dec, aErr := g.approvals.Request(ctx, PendingApproval{
			Profile:     profileName,
			Server:      server,
			Tool:        tool,
			ToolHash:    toolHash,
			ArgsPreview: argsPreview,
			ArgsJSON:    argsJSON,
		}, g.getApprovalTimeout())
		if aErr != nil {
			g.guard.RecordApprovalDeny()
			dur := time.Since(start).Milliseconds()
			status := "approval_denied"
			if errors.Is(aErr, errApprovalTimeout) {
				status = "approval_timeout"
			} else if ctx.Err() != nil {
				status = "cancelled"
			}
			msg := fmt.Sprintf("approval for %s.%s did not complete: %v", server, tool, aErr)
			g.events.Record(Event{
				Kind:          "invoke",
				Profile:       profileName,
				Server:        server,
				Tool:          tool,
				ToolHash:      toolHash,
				Status:        status,
				DurationMs:    dur,
				ArgsPreview:   argsPreview,
				ArgsJSON:      argsJSON,
				ArgsTruncated: argsTrunc,
				Message:       msg,
			})
			return InvokeOutcome{Status: status, DurationMs: dur, Error: msg}
		}
		if !dec.Allow {
			g.guard.RecordApprovalDeny()
			dur := time.Since(start).Milliseconds()
			msg := fmt.Sprintf("tool %q on server %q denied by operator", tool, server)
			if dec.Reason != "" {
				msg += ": " + dec.Reason
			}
			g.events.Record(Event{
				Kind:          "invoke",
				Profile:       profileName,
				Server:        server,
				Tool:          tool,
				ToolHash:      toolHash,
				Status:        "approval_denied",
				DurationMs:    dur,
				ArgsPreview:   argsPreview,
				ArgsJSON:      argsJSON,
				ArgsTruncated: argsTrunc,
				Message:       msg,
			})
			return InvokeOutcome{Status: "approval_denied", DurationMs: dur, Error: msg}
		}
		// If operator edited arguments on approval, re-normalize and re-verify DLP + JSON Schema.
		argsEdited := false
		if len(bytes.TrimSpace(dec.EditedArgs)) > 0 {
			editedNorm, eErr := normalizeToolArguments(dec.EditedArgs)
			if eErr != nil {
				dur := time.Since(start).Milliseconds()
				msg := "invalid edited approval arguments: " + eErr.Error()
				g.events.Record(Event{
					Kind:          "invoke",
					Profile:       profileName,
					Server:        server,
					Tool:          tool,
					ToolHash:      toolHash,
					Status:        "error",
					DurationMs:    dur,
					ArgsPreview:   argsPreview,
					ArgsJSON:      argsJSON,
					ArgsTruncated: argsTrunc,
					Message:       msg,
				})
				return InvokeOutcome{Status: "error", DurationMs: dur, Error: msg}
			}
			ep, ej, et := formatArgsCapture(editedNorm)
			if sc.BlockSecretArgsEnabled() {
				if secretKinds := guard.DetectSecretsJSON(editedNorm); len(secretKinds) > 0 {
					g.guard.RecordSecretArgBlock()
					dur := time.Since(start).Milliseconds()
					msg := fmt.Sprintf("outbound secret detected in approved arguments (%s); blocked", strings.Join(secretKinds, ", "))
					g.events.Record(Event{
						Kind:          "invoke",
						Profile:       profileName,
						Server:        server,
						Tool:          tool,
						ToolHash:      toolHash,
						Status:        "secret_arg_blocked",
						DurationMs:    dur,
						ArgsPreview:   ep,
						ArgsJSON:      ej,
						ArgsTruncated: et,
						Message:       msg,
					})
					return InvokeOutcome{Status: "secret_arg_blocked", DurationMs: dur, Error: msg}
				}
			}
			if len(sc.AllowedPaths) > 0 {
				if pErr := guard.ValidateAllowedPaths(sc.AllowedPaths, sc.Dir, editedNorm); pErr != nil {
					g.guard.RecordPathBlock()
					dur := time.Since(start).Milliseconds()
					g.events.Record(Event{
						Kind:          "invoke",
						Profile:       profileName,
						Server:        server,
						Tool:          tool,
						ToolHash:      toolHash,
						Status:        "path_blocked",
						DurationMs:    dur,
						ArgsPreview:   ep,
						ArgsJSON:      ej,
						ArgsTruncated: et,
						Message:       pErr.Error(),
					})
					return InvokeOutcome{Status: "path_blocked", DurationMs: dur, Error: pErr.Error()}
				}
			}
			if sc.ValidateArgsEnabled() && cachedFound && len(cachedTool.InputSchema) > 0 {
				if vErr := guard.ValidateArguments(cachedTool.InputSchema, editedNorm); vErr != nil {
					g.guard.RecordValidationReject()
					dur := time.Since(start).Milliseconds()
					g.events.Record(Event{
						Kind:          "invoke",
						Profile:       profileName,
						Server:        server,
						Tool:          tool,
						ToolHash:      toolHash,
						Status:        "validation_rejected",
						DurationMs:    dur,
						ArgsPreview:   ep,
						ArgsJSON:      ej,
						ArgsTruncated: et,
						Message:       vErr.Error(),
					})
					return InvokeOutcome{Status: "validation_rejected", DurationMs: dur, Error: vErr.Error()}
				}
			}
			normalizedArgs = editedNorm
			argsPreview, argsJSON, argsTrunc = ep, ej, et
			argsEdited = true
		}
		approveMsg := "approved by operator"
		if argsEdited {
			approveMsg = "approved by operator (arguments edited)"
		}
		g.events.Record(Event{
			Kind:          "approval",
			Profile:       profileName,
			Server:        server,
			Tool:          tool,
			ToolHash:      toolHash,
			Status:        "ok",
			ArgsPreview:   argsPreview,
			ArgsJSON:      argsJSON,
			ArgsTruncated: argsTrunc,
			Message:       approveMsg,
		})
	}

	maxBytes := sc.MaxResultBytes
	if maxBytes < 0 {
		maxBytes = 0
	}

	// Single-Flight coalescing + TTL read-only cache for explicitly opted-in cacheTools.
	if sc.IsToolCacheable(tool) && !needsApproval {
		cOut, fromCache, cErr := g.cache.Do(ctx, server, tool, normalizedArgs, sc.CacheTTL.Duration, func(callCtx context.Context) (CachedCallResult, error) {
			rawResult, err := g.pool.Call(callCtx, server, "tools/call", map[string]any{
				"name":      tool,
				"arguments": normalizedArgs,
			})
			if err != nil {
				return CachedCallResult{}, err
			}
			if len(bytes.TrimSpace(rawResult)) == 0 {
				rawResult = json.RawMessage(`{"content":[]}`)
			}
			rep := guard.ProcessOutput(rawResult, guard.OutputOptions{
				RedactSecrets:  sc.RedactSecretsEnabled(),
				StripFields:    sc.StripFields,
				MaxArrayItems:  sc.MaxArrayItems,
				MaxResultBytes: maxBytes,
				SpillDir:       spillDir,
				Server:         server,
				Tool:           tool,
			})
			g.guard.RecordRedactions(rep.Redactions)
			g.guard.RecordTrim(rep.BytesTrimmed)
			if rep.Spilled {
				g.guard.RecordSpill(rep.OriginalBytes)
			}
			return CachedCallResult{
				Result:     rep.Result,
				Redactions: rep.Redactions,
				Spilled:    rep.Spilled,
				SpillPath:  rep.SpillPath,
				Cacheable:  !rep.Spilled && !isMCPErrorResult(rep.Result),
			}, nil
		})
		if cErr != nil {
			dur := time.Since(start).Milliseconds()
			errMsg := cErr.Error()
			redactions := 0
			if sc.RedactSecretsEnabled() {
				errMsg, redactions = guard.RedactString(errMsg)
				if redactions > 0 {
					g.guard.RecordRedactions(redactions)
				}
			}
			g.events.Record(Event{
				Kind:          "invoke",
				Profile:       profileName,
				Server:        server,
				Tool:          tool,
				ToolHash:      toolHash,
				Status:        "error",
				DurationMs:    dur,
				Redactions:    redactions,
				ArgsPreview:   argsPreview,
				ArgsJSON:      argsJSON,
				ArgsTruncated: argsTrunc,
				Message:       errMsg,
			})
			return InvokeOutcome{Status: "error", DurationMs: dur, Redactions: redactions, Error: errMsg}
		}
		dur := time.Since(start).Milliseconds()
		g.events.Record(Event{
			Kind:          "invoke",
			Profile:       profileName,
			Server:        server,
			Tool:          tool,
			ToolHash:      toolHash,
			Status:        "ok",
			DurationMs:    dur,
			Redactions:    cOut.Redactions,
			Cached:        fromCache,
			Spilled:       cOut.Spilled,
			SpillPath:     cOut.SpillPath,
			ArgsPreview:   argsPreview,
			ArgsJSON:      argsJSON,
			ArgsTruncated: argsTrunc,
			ResultPreview: formatResultPreview(cOut.Result),
		})
		return InvokeOutcome{
			OK:         true,
			Status:     "ok",
			DurationMs: dur,
			Redactions: cOut.Redactions,
			Cached:     fromCache,
			Spilled:    cOut.Spilled,
			SpillPath:  cOut.SpillPath,
			Result:     cOut.Result,
		}
	}

	// Write-Barrier: any non-cached tool invocation invalidates cached read results for this server.
	if len(sc.CacheTools) > 0 {
		g.cache.InvalidateServer(server)
	}

	downstreamParams := map[string]any{
		"name":      tool,
		"arguments": normalizedArgs,
	}
	rawResult, err := g.pool.Call(ctx, server, "tools/call", downstreamParams)
	if err != nil {
		dur := time.Since(start).Milliseconds()
		errMsg := err.Error()
		redactions := 0
		if sc.RedactSecretsEnabled() {
			errMsg, redactions = guard.RedactString(errMsg)
			if redactions > 0 {
				g.guard.RecordRedactions(redactions)
			}
		}
		g.events.Record(Event{
			Kind:          "invoke",
			Profile:       profileName,
			Server:        server,
			Tool:          tool,
			ToolHash:      toolHash,
			Status:        "error",
			DurationMs:    dur,
			Redactions:    redactions,
			ArgsPreview:   argsPreview,
			ArgsJSON:      argsJSON,
			ArgsTruncated: argsTrunc,
			Message:       errMsg,
		})
		return InvokeOutcome{Status: "error", DurationMs: dur, Redactions: redactions, Error: errMsg}
	}

	if len(bytes.TrimSpace(rawResult)) == 0 {
		rawResult = json.RawMessage(`{"content":[]}`)
	}

	rep := guard.ProcessOutput(rawResult, guard.OutputOptions{
		RedactSecrets:  sc.RedactSecretsEnabled(),
		StripFields:    sc.StripFields,
		MaxArrayItems:  sc.MaxArrayItems,
		MaxResultBytes: maxBytes,
		SpillDir:       spillDir,
		Server:         server,
		Tool:           tool,
	})
	g.guard.RecordRedactions(rep.Redactions)
	g.guard.RecordTrim(rep.BytesTrimmed)
	if rep.Spilled {
		g.guard.RecordSpill(rep.OriginalBytes)
	}
	dur := time.Since(start).Milliseconds()
	g.events.Record(Event{
		Kind:          "invoke",
		Profile:       profileName,
		Server:        server,
		Tool:          tool,
		ToolHash:      toolHash,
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

func isMCPErrorResult(raw json.RawMessage) bool {
	if !bytes.Contains(raw, []byte(`"isError"`)) {
		return false
	}
	var probe struct {
		IsError bool `json:"isError"`
	}
	return json.Unmarshal(raw, &probe) == nil && probe.IsError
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

func (g *Gateway) toolStopServer(ctx context.Context, id json.RawMessage, rawArgs json.RawMessage) *jsonrpc.Message {
	pName, prof, hasProf, profValid := g.resolveProfile(ctx)
	if hasProf && !profValid {
		return textToolResult(id, map[string]string{"error": fmt.Sprintf("unknown profile %q", pName)}, true)
	}
	var args struct {
		Server string `json:"server"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return jsonrpc.NewErrorResponse(id, jsonrpc.CodeInvalidParams, "invalid stop_server arguments: "+err.Error())
	}
	if args.Server == "" {
		return jsonrpc.NewErrorResponse(id, jsonrpc.CodeInvalidParams, "stop_server requires server")
	}
	if hasProf {
		if args.Server == "*" {
			stopped := make([]string, 0)
			for _, name := range g.pool.ServerNames() {
				if prof.AllowsServer(name) {
					if _, err := g.StopServer(name); err == nil {
						stopped = append(stopped, name)
					}
				}
			}
			return textToolResult(id, map[string]any{"stopped": stopped}, false)
		}
		if !prof.AllowsServer(args.Server) {
			return textToolResult(id, map[string]string{"error": fmt.Sprintf("server %q is not permitted in profile %q", args.Server, pName)}, true)
		}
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

func (g *Gateway) toolReloadConfig(ctx context.Context, id json.RawMessage, rawArgs json.RawMessage) *jsonrpc.Message {
	pName, _, hasProf, _ := g.resolveProfile(ctx)
	if hasProf {
		return textToolResult(id, map[string]string{"error": fmt.Sprintf("reload_config is not permitted on scoped profile %q", pName)}, true)
	}
	var args struct {
		Path string `json:"path"`
	}
	trimmed := bytes.TrimSpace(rawArgs)
	if len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
		if err := json.Unmarshal(trimmed, &args); err != nil {
			return jsonrpc.NewErrorResponse(id, jsonrpc.CodeInvalidParams, "invalid reload_config arguments: "+err.Error())
		}
	}
	if len(bytes.TrimSpace([]byte(args.Path))) > 0 {
		return jsonrpc.NewErrorResponse(id, jsonrpc.CodeInvalidParams, "reload_config does not allow overriding the startup config path")
	}

	added, updated, removed, err := g.ReloadConfig("")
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

func (g *Gateway) toolGatewayStats(ctx context.Context, id json.RawMessage) *jsonrpc.Message {
	pName, prof, hasProf, profValid := g.resolveProfile(ctx)
	if hasProf && !profValid {
		return textToolResult(id, map[string]string{"error": fmt.Sprintf("unknown profile %q", pName)}, true)
	}
	srvs := g.pool.Stats()
	if hasProf {
		filtered := make([]pool.ServerStats, 0, len(srvs))
		for _, st := range srvs {
			if prof.AllowsServer(st.Name) {
				filtered = append(filtered, st)
			}
		}
		srvs = filtered
	}
	payload := map[string]any{
		"servers": srvs,
		"tokens":  g.catalog.TokenSavings(),
		"guard":   g.guard.Snapshot(),
		"cache":   g.cache.Snapshot(),
	}
	return textToolResult(id, payload, false)
}

func (g *Gateway) refreshServer(ctx context.Context, server string) (int, error) {
	return g.refreshServerWithMode(ctx, server, false)
}

func (g *Gateway) refreshServerWithMode(ctx context.Context, server string, approveNewPins bool) (int, error) {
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

	drifted, err := g.catalog.UpdateServerWithPins(server, allTools, sc.PinToolsEnabled(), approveNewPins)
	if err != nil {
		return 0, err
	}
	if len(drifted) > 0 {
		g.cache.InvalidateServer(server)
		msg := fmt.Sprintf("tool schema drift detected on %q: %s", server, strings.Join(drifted, ", "))
		fmt.Fprintf(g.logs, "[%s] warning: %s\n", server, msg)
		g.events.Record(Event{
			Kind:    "sync",
			Server:  server,
			Status:  "pin_drift",
			Message: msg,
		})
	}
	if warnsByTool := g.catalog.ServerWarnings(server); len(warnsByTool) > 0 {
		names := make([]string, 0, len(warnsByTool))
		for tName := range warnsByTool {
			names = append(names, tName)
		}
		sort.Strings(names)
		summary := make([]string, 0, len(names))
		for _, tName := range names {
			ws := strings.Join(warnsByTool[tName], ", ")
			fmt.Fprintf(g.logs, "[%s] warning: potential tool poisoning in %q: %s\n", server, tName, ws)
			summary = append(summary, tName+" ("+ws+")")
		}
		g.events.Record(Event{
			Kind:    "sync",
			Server:  server,
			Status:  "poison_warning",
			Message: fmt.Sprintf("potential tool poisoning detected on %q: %s", server, strings.Join(summary, "; ")),
		})
	}
	// Best-effort lazy discovery of resources, resource templates, and prompts strictly gated by
	// capabilities advertised during initialize (avoids hanging or tripping breakers on tool-only servers).
	if ctx.Err() == nil {
		caps := g.pool.ServerCapabilities(server)
		var resList []catalog.Resource
		var tplList []catalog.ResourceTemplate
		var prList []catalog.Prompt
		var resOK, tplOK, prOK bool
		probeTimeout := discoveryProbeTimeout(sc)
		if caps.Resources {
			resList, resOK = g.fetchDownstreamResources(ctx, server, probeTimeout)
			tplList, tplOK = g.fetchDownstreamResourceTemplates(ctx, server, probeTimeout)
		}
		if caps.Prompts {
			prList, prOK = g.fetchDownstreamPrompts(ctx, server, probeTimeout)
		}
		if resOK || tplOK || prOK {
			_ = g.catalog.UpdateServerExtrasPartial(server, resList, resOK, tplList, tplOK, prList, prOK)
		}
	}

	return len(allTools), nil
}

func negotiateProtocolVersion(params json.RawMessage) string {
	if len(bytes.TrimSpace(params)) == 0 {
		return ProtocolVersion
	}
	var p struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if err := json.Unmarshal(params, &p); err != nil {
		return ProtocolVersion
	}
	req := strings.TrimSpace(p.ProtocolVersion)
	for _, sv := range SupportedProtocolVersions {
		if req == sv {
			return req
		}
	}
	return ProtocolVersion
}

const extraDiscoveryProbeTimeout = 5 * time.Second

func discoveryProbeTimeout(sc config.ServerConfig) time.Duration {
	d := extraDiscoveryProbeTimeout
	if sc.CallTimeout.Duration > 0 && d >= sc.CallTimeout.Duration {
		d = sc.CallTimeout.Duration / 2
		if d < 200*time.Millisecond {
			d = 200 * time.Millisecond
		}
	}
	return d
}

func (g *Gateway) fetchDownstreamResources(ctx context.Context, server string, timeout time.Duration) ([]catalog.Resource, bool) {
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	raw, err := g.pool.Call(probeCtx, server, "resources/list", map[string]any{})
	if err != nil {
		return nil, false
	}
	var resp struct {
		Resources []catalog.Resource `json:"resources"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, false
	}
	return resp.Resources, true
}

func (g *Gateway) fetchDownstreamResourceTemplates(ctx context.Context, server string, timeout time.Duration) ([]catalog.ResourceTemplate, bool) {
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	raw, err := g.pool.Call(probeCtx, server, "resources/templates/list", map[string]any{})
	if err != nil {
		return nil, false
	}
	var resp struct {
		ResourceTemplates []catalog.ResourceTemplate `json:"resourceTemplates"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, false
	}
	return resp.ResourceTemplates, true
}

func (g *Gateway) fetchDownstreamPrompts(ctx context.Context, server string, timeout time.Duration) ([]catalog.Prompt, bool) {
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	raw, err := g.pool.Call(probeCtx, server, "prompts/list", map[string]any{})
	if err != nil {
		return nil, false
	}
	var resp struct {
		Prompts []catalog.Prompt `json:"prompts"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, false
	}
	return resp.Prompts, true
}

const resourceURIPrefix = "mcplazy://"

func namespaceResourceURI(server, origURI string) string {
	return resourceURIPrefix + server + "/" + origURI
}

func parseNamespacedResourceURI(uri string) (server, origURI string, ok bool) {
	if !strings.HasPrefix(uri, resourceURIPrefix) {
		return "", "", false
	}
	rest := strings.TrimPrefix(uri, resourceURIPrefix)
	idx := strings.IndexByte(rest, '/')
	if idx <= 0 || idx+1 >= len(rest) {
		return "", "", false
	}
	return rest[:idx], rest[idx+1:], true
}

func (g *Gateway) handleResourcesList(ctx context.Context, id json.RawMessage) *jsonrpc.Message {
	pName, prof, hasProf, profValid := g.resolveProfile(ctx)
	if hasProf && !profValid {
		return jsonrpc.NewErrorResponse(id, jsonrpc.CodeInvalidRequest, fmt.Sprintf("unknown profile %q", pName))
	}
	cached := g.catalog.ListResources(func(srv string) bool {
		sc, _, ok := g.getServerConfig(srv)
		if !ok || sc.Disabled {
			return false
		}
		if hasProf && !prof.AllowsServer(srv) {
			return false
		}
		return true
	})
	out := make([]map[string]any, 0, len(cached))
	for _, r := range cached {
		item := map[string]any{
			"uri":  namespaceResourceURI(r.Server, r.URI),
			"name": r.Server + "/" + r.Name,
		}
		if r.Title != "" {
			item["title"] = r.Title
		}
		if r.Description != "" {
			item["description"] = r.Description
		}
		if r.MimeType != "" {
			item["mimeType"] = r.MimeType
		}
		out = append(out, item)
	}
	resp, _ := jsonrpc.NewResponse(id, map[string]any{"resources": out})
	return resp
}

func (g *Gateway) handleResourceTemplatesList(ctx context.Context, id json.RawMessage) *jsonrpc.Message {
	pName, prof, hasProf, profValid := g.resolveProfile(ctx)
	if hasProf && !profValid {
		return jsonrpc.NewErrorResponse(id, jsonrpc.CodeInvalidRequest, fmt.Sprintf("unknown profile %q", pName))
	}
	cached := g.catalog.ListResourceTemplates(func(srv string) bool {
		sc, _, ok := g.getServerConfig(srv)
		if !ok || sc.Disabled {
			return false
		}
		if hasProf && !prof.AllowsServer(srv) {
			return false
		}
		return true
	})
	out := make([]map[string]any, 0, len(cached))
	for _, rt := range cached {
		item := map[string]any{
			"uriTemplate": namespaceResourceURI(rt.Server, rt.URITemplate),
			"name":        rt.Server + "/" + rt.Name,
		}
		if rt.Title != "" {
			item["title"] = rt.Title
		}
		if rt.Description != "" {
			item["description"] = rt.Description
		}
		if rt.MimeType != "" {
			item["mimeType"] = rt.MimeType
		}
		out = append(out, item)
	}
	resp, _ := jsonrpc.NewResponse(id, map[string]any{"resourceTemplates": out})
	return resp
}

func (g *Gateway) handleResourcesRead(ctx context.Context, msg *jsonrpc.Message) *jsonrpc.Message {
	start := time.Now()
	pName, prof, hasProf, profValid := g.resolveProfile(ctx)
	if hasProf && !profValid {
		return jsonrpc.NewErrorResponse(msg.ID, jsonrpc.CodeInvalidRequest, fmt.Sprintf("unknown profile %q", pName))
	}
	var p struct {
		URI string `json:"uri"`
	}
	if err := json.Unmarshal(msg.Params, &p); err != nil || strings.TrimSpace(p.URI) == "" {
		return jsonrpc.NewErrorResponse(msg.ID, jsonrpc.CodeInvalidParams, "resources/read requires uri")
	}
	server, origURI, ok := parseNamespacedResourceURI(strings.TrimSpace(p.URI))
	if !ok {
		return jsonrpc.NewErrorResponse(msg.ID, jsonrpc.CodeInvalidParams, "resource uri must use mcplazy://<server>/<uri> namespace")
	}
	sc, spillDir, exists := g.getServerConfig(server)
	if !exists || sc.Disabled {
		return jsonrpc.NewErrorResponse(msg.ID, jsonrpc.CodeInvalidParams, fmt.Sprintf("unknown or disabled server %q", server))
	}
	if hasProf && !prof.AllowsServer(server) {
		return jsonrpc.NewErrorResponse(msg.ID, jsonrpc.CodeInvalidRequest, fmt.Sprintf("server %q is not permitted in profile %q", server, pName))
	}
	if len(sc.AllowedPaths) > 0 {
		if pErr := guard.ValidateFileURI(sc.AllowedPaths, sc.Dir, origURI); pErr != nil {
			g.guard.RecordPathBlock()
			g.events.Record(Event{
				Kind:       "resource",
				Profile:    pName,
				Server:     server,
				Tool:       origURI,
				Status:     "path_blocked",
				DurationMs: time.Since(start).Milliseconds(),
				Message:    pErr.Error(),
			})
			return jsonrpc.NewErrorResponse(msg.ID, jsonrpc.CodeInvalidRequest, pErr.Error())
		}
	}
	if sc.RateLimitPerMin > 0 {
		if rErr := g.rates.Allow(server, sc.RateLimitPerMin, sc.RateLimitBurst); rErr != nil {
			g.guard.RecordRateLimitBlock()
			g.events.Record(Event{
				Kind:       "resource",
				Profile:    pName,
				Server:     server,
				Tool:       origURI,
				Status:     "rate_limited",
				DurationMs: time.Since(start).Milliseconds(),
				Message:    rErr.Error(),
			})
			return jsonrpc.NewErrorResponse(msg.ID, jsonrpc.CodeInvalidRequest, rErr.Error())
		}
	}

	raw, err := g.pool.Call(ctx, server, "resources/read", map[string]any{"uri": origURI})
	if err != nil {
		errMsg := err.Error()
		redactions := 0
		if sc.RedactSecretsEnabled() {
			errMsg, redactions = guard.RedactString(errMsg)
			g.guard.RecordRedactions(redactions)
		}
		g.events.Record(Event{
			Kind:       "resource",
			Profile:    pName,
			Server:     server,
			Tool:       origURI,
			Status:     "error",
			DurationMs: time.Since(start).Milliseconds(),
			Redactions: redactions,
			Message:    errMsg,
		})
		return jsonrpc.NewErrorResponse(msg.ID, jsonrpc.CodeInternalError, errMsg)
	}

	if len(bytes.TrimSpace(raw)) == 0 {
		raw = json.RawMessage(`{"contents":[]}`)
	}

	maxBytes := sc.MaxResultBytes
	if maxBytes < 0 {
		maxBytes = 0
	}
	rep := guard.ProcessOutput(raw, guard.OutputOptions{
		RedactSecrets:  sc.RedactSecretsEnabled(),
		StripFields:    sc.StripFields,
		MaxArrayItems:  sc.MaxArrayItems,
		MaxResultBytes: maxBytes,
		SpillDir:       spillDir,
		Server:         server,
		Tool:           "resource",
		ResourceURI:    origURI,
	})
	g.guard.RecordRedactions(rep.Redactions)
	g.guard.RecordTrim(rep.BytesTrimmed)
	if rep.Spilled {
		g.guard.RecordSpill(rep.OriginalBytes)
	}
	g.events.Record(Event{
		Kind:       "resource",
		Profile:    pName,
		Server:     server,
		Tool:       origURI,
		Status:     "ok",
		DurationMs: time.Since(start).Milliseconds(),
		Redactions: rep.Redactions,
		Spilled:    rep.Spilled,
		SpillPath:  rep.SpillPath,
	})
	return &jsonrpc.Message{
		JSONRPC: jsonrpc.Version,
		ID:      msg.ID,
		Result:  rep.Result,
	}
}

func (g *Gateway) handlePromptsList(ctx context.Context, id json.RawMessage) *jsonrpc.Message {
	pName, prof, hasProf, profValid := g.resolveProfile(ctx)
	if hasProf && !profValid {
		return jsonrpc.NewErrorResponse(id, jsonrpc.CodeInvalidRequest, fmt.Sprintf("unknown profile %q", pName))
	}
	cached := g.catalog.ListPrompts(func(srv string) bool {
		sc, _, ok := g.getServerConfig(srv)
		if !ok || sc.Disabled {
			return false
		}
		if hasProf && !prof.AllowsServer(srv) {
			return false
		}
		return true
	})
	out := make([]map[string]any, 0, len(cached))
	for _, pr := range cached {
		item := map[string]any{
			"name": pr.Server + "/" + pr.Name,
		}
		if pr.Title != "" {
			item["title"] = pr.Title
		}
		if pr.Description != "" {
			item["description"] = pr.Description
		}
		if len(pr.Arguments) > 0 {
			item["arguments"] = pr.Arguments
		}
		out = append(out, item)
	}
	resp, _ := jsonrpc.NewResponse(id, map[string]any{"prompts": out})
	return resp
}

func (g *Gateway) handlePromptsGet(ctx context.Context, msg *jsonrpc.Message) *jsonrpc.Message {
	start := time.Now()
	pName, prof, hasProf, profValid := g.resolveProfile(ctx)
	if hasProf && !profValid {
		return jsonrpc.NewErrorResponse(msg.ID, jsonrpc.CodeInvalidRequest, fmt.Sprintf("unknown profile %q", pName))
	}
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments,omitempty"`
	}
	if err := json.Unmarshal(msg.Params, &p); err != nil || strings.TrimSpace(p.Name) == "" {
		return jsonrpc.NewErrorResponse(msg.ID, jsonrpc.CodeInvalidParams, "prompts/get requires name")
	}
	server, promptName, ok := strings.Cut(strings.TrimSpace(p.Name), "/")
	if !ok || server == "" || promptName == "" {
		return jsonrpc.NewErrorResponse(msg.ID, jsonrpc.CodeInvalidParams, "prompt name must use <server>/<prompt> namespace")
	}
	sc, _, exists := g.getServerConfig(server)
	if !exists || sc.Disabled {
		return jsonrpc.NewErrorResponse(msg.ID, jsonrpc.CodeInvalidParams, fmt.Sprintf("unknown or disabled server %q", server))
	}
	if hasProf && !prof.AllowsServer(server) {
		return jsonrpc.NewErrorResponse(msg.ID, jsonrpc.CodeInvalidRequest, fmt.Sprintf("server %q is not permitted in profile %q", server, pName))
	}
	if sc.BlockSecretArgsEnabled() && len(bytes.TrimSpace(p.Arguments)) > 0 {
		if kinds := guard.DetectSecretsJSON(p.Arguments); len(kinds) > 0 {
			g.guard.RecordSecretArgBlock()
			errMsg := fmt.Sprintf("outbound secret detected in prompt arguments (%s); blocked", strings.Join(kinds, ", "))
			g.events.Record(Event{
				Kind:       "prompt",
				Profile:    pName,
				Server:     server,
				Tool:       promptName,
				Status:     "secret_arg_blocked",
				DurationMs: time.Since(start).Milliseconds(),
				Message:    errMsg,
			})
			return jsonrpc.NewErrorResponse(msg.ID, jsonrpc.CodeInvalidRequest, errMsg)
		}
	}
	if sc.RateLimitPerMin > 0 {
		if rErr := g.rates.Allow(server, sc.RateLimitPerMin, sc.RateLimitBurst); rErr != nil {
			g.guard.RecordRateLimitBlock()
			g.events.Record(Event{
				Kind:       "prompt",
				Profile:    pName,
				Server:     server,
				Tool:       promptName,
				Status:     "rate_limited",
				DurationMs: time.Since(start).Milliseconds(),
				Message:    rErr.Error(),
			})
			return jsonrpc.NewErrorResponse(msg.ID, jsonrpc.CodeInvalidRequest, rErr.Error())
		}
	}

	params := map[string]any{"name": promptName}
	if len(bytes.TrimSpace(p.Arguments)) > 0 && !bytes.Equal(bytes.TrimSpace(p.Arguments), []byte("null")) {
		params["arguments"] = p.Arguments
	}
	raw, err := g.pool.Call(ctx, server, "prompts/get", params)
	if err != nil {
		errMsg := err.Error()
		redactions := 0
		if sc.RedactSecretsEnabled() {
			errMsg, redactions = guard.RedactString(errMsg)
			g.guard.RecordRedactions(redactions)
		}
		g.events.Record(Event{
			Kind:       "prompt",
			Profile:    pName,
			Server:     server,
			Tool:       promptName,
			Status:     "error",
			DurationMs: time.Since(start).Milliseconds(),
			Redactions: redactions,
			Message:    errMsg,
		})
		return jsonrpc.NewErrorResponse(msg.ID, jsonrpc.CodeInternalError, errMsg)
	}

	if len(bytes.TrimSpace(raw)) == 0 {
		raw = json.RawMessage(`{"messages":[]}`)
	}
	res := raw
	redactions := 0
	if sc.RedactSecretsEnabled() {
		res, redactions = guard.RedactJSON(raw)
		g.guard.RecordRedactions(redactions)
	}
	g.events.Record(Event{
		Kind:       "prompt",
		Profile:    pName,
		Server:     server,
		Tool:       promptName,
		Status:     "ok",
		DurationMs: time.Since(start).Milliseconds(),
		Redactions: redactions,
	})
	return &jsonrpc.Message{
		JSONRPC: jsonrpc.Version,
		ID:      msg.ID,
		Result:  res,
	}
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
