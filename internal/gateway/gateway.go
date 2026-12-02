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

	"github.com/r3379722985-arch/mcplazy/internal/catalog"
	"github.com/r3379722985-arch/mcplazy/internal/config"
	"github.com/r3379722985-arch/mcplazy/internal/guard"
	"github.com/r3379722985-arch/mcplazy/internal/jsonrpc"
	"github.com/r3379722985-arch/mcplazy/internal/pool"
)

const (
	ServerName      = "mcplazy"
	ServerVersion   = "0.4.3"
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
	guard   *guard.Tracker
	loops   *guard.LoopDetector
}

// New constructs a Gateway with its process pool and tool catalog.
func New(cfg *config.Config, stderrSink io.Writer) *Gateway {
	return NewWithConfigPath(cfg, "", stderrSink)
}

// NewWithConfigPath constructs a Gateway and remembers the config path for runtime hot-reloading.
func NewWithConfigPath(cfg *config.Config, cfgPath string, stderrSink io.Writer) *Gateway {
	metaBytes, _ := json.Marshal(metaTools)
	tags := extractTags(cfg)
	cat := catalog.New(cfg.CachePath, tags, len(metaBytes), stderrSink)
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
	return &Gateway{
		cfgPath: cfgPath,
		cfg:     cfg,
		pool:    pool.New(cfg, stderrSink),
		catalog: cat,
		guard:   &guard.Tracker{},
		loops:   guard.NewLoopDetector(),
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

// Close shuts down all downstream processes cleanly.
func (g *Gateway) Close() {
	g.pool.Close()
}

// ReloadConfig reloads configuration from disk and hot-applies changes to pool and catalog.
func (g *Gateway) ReloadConfig(overridePath string) (added, updated, removed []string, err error) {
	g.reloadMu.Lock()
	defer g.reloadMu.Unlock()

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

	return added, updated, removed, nil
}

// SyncAll cold-starts each enabled server once, caches its tools/list, and immediately stops it.
func (g *Gateway) SyncAll(ctx context.Context) (map[string]int, error) {
	counts := make(map[string]int)
	var firstErr error
	for _, name := range g.pool.ServerNames() {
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
	return counts, firstErr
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
				continue
			}

			wg.Add(1)
			go func(m *jsonrpc.Message) {
				defer wg.Done()
				resp := g.HandleMessage(serveCtx, m)
				if resp != nil && serveCtx.Err() == nil {
					_ = writer.WriteMessage(resp)
				}
			}(res.msg)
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
		Description  string            `json:"description,omitempty"`
		Tags         []string          `json:"tags,omitempty"`
		State        pool.ServerState  `json:"state"`
		CircuitState pool.CircuitState `json:"circuit_state"`
		KeepWarm     bool              `json:"keep_warm,omitempty"`
		CachedTools  int               `json:"cached_tools"`
	}
	items := make([]item, 0, len(stats))
	for _, st := range stats {
		sc, _, _ := g.getServerConfig(st.Name)
		items = append(items, item{
			Name:         st.Name,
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

	sc, spillDir, ok := g.getServerConfig(args.Server)
	if !ok || sc.Disabled {
		return textToolResult(id, map[string]string{"error": fmt.Sprintf("unknown or disabled server %q", args.Server)}, true)
	}
	if !sc.IsToolAllowed(args.Tool) {
		return textToolResult(id, map[string]string{"error": fmt.Sprintf("tool %q is blocked by policy on server %q", args.Tool, args.Server)}, true)
	}

	normalizedArgs, err := normalizeToolArguments(args.Arguments)
	if err != nil {
		return jsonrpc.NewErrorResponse(id, jsonrpc.CodeInvalidParams, err.Error())
	}

	// Zero-cold-start pre-flight validation against cached inputSchema before waking the process.
	if sc.ValidateArgsEnabled() {
		if cachedTool, found := g.catalog.GetTool(args.Server, args.Tool); found && len(cachedTool.InputSchema) > 0 {
			if vErr := guard.ValidateArguments(cachedTool.InputSchema, normalizedArgs); vErr != nil {
				g.guard.RecordValidationReject()
				return textToolResult(id, map[string]string{"error": vErr.Error()}, true)
			}
		}
	}

	loopThreshold, loopWindow := g.getLoopConfig()
	if lErr := g.loops.Check(args.Server, args.Tool, normalizedArgs, loopThreshold, loopWindow); lErr != nil {
		g.guard.RecordLoopBlock()
		return textToolResult(id, map[string]string{"error": lErr.Error()}, true)
	}

	downstreamParams := map[string]any{
		"name":      args.Tool,
		"arguments": normalizedArgs,
	}
	rawResult, err := g.pool.Call(ctx, args.Server, "tools/call", downstreamParams)
	if err != nil {
		return textToolResult(id, map[string]string{"error": err.Error()}, true)
	}

	maxBytes := sc.MaxResultBytes
	if maxBytes < 0 {
		maxBytes = 0
	}
	rep := guard.ProcessOutput(rawResult, guard.OutputOptions{
		RedactSecrets:  sc.RedactSecretsEnabled(),
		MaxResultBytes: maxBytes,
		SpillDir:       spillDir,
		Server:         args.Server,
		Tool:           args.Tool,
	})
	g.guard.RecordRedactions(rep.Redactions)
	if rep.Spilled {
		g.guard.RecordSpill(rep.OriginalBytes)
	}

	return &jsonrpc.Message{
		JSONRPC: jsonrpc.Version,
		ID:      id,
		Result:  rep.Result,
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
	if args.Server == "*" {
		names := g.pool.ServerNames()
		for _, name := range names {
			g.pool.StopServer(name)
		}
		return textToolResult(id, map[string]any{"stopped": names}, false)
	}
	sc, _, ok := g.getServerConfig(args.Server)
	if !ok || sc.Disabled {
		return textToolResult(id, map[string]string{"error": fmt.Sprintf("unknown or disabled server %q", args.Server)}, true)
	}
	g.pool.StopServer(args.Server)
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
	b, _ := json.Marshal(payload)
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
