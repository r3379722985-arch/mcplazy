package gateway

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/r3379722985-arch/mcplazy/internal/catalog"
	"github.com/r3379722985-arch/mcplazy/internal/guard"
	"github.com/r3379722985-arch/mcplazy/internal/pool"
)

//go:embed ui/index.html
var uiIndexHTML []byte

// DashboardServer merges pool runtime metrics with sanitized server metadata and cached tool count.
// Secret values in env/headers are never exposed; only key names are included.
type DashboardServer struct {
	pool.ServerStats
	Description   string   `json:"description,omitempty"`
	Tags          []string `json:"tags,omitempty"`
	CachedTools      int      `json:"cached_tools"`
	QuarantinedTools int      `json:"quarantined_tools,omitempty"`
	PinTools         bool     `json:"pin_tools,omitempty"`
	Target           string   `json:"target,omitempty"`
	IdleTimeout   string   `json:"idle_timeout,omitempty"`
	MaxConcurrent int      `json:"max_concurrent,omitempty"`
	ValidateArgs  bool     `json:"validate_args"`
	RedactSecrets bool     `json:"redact_secrets"`
	InheritEnv    bool     `json:"inherit_env"`
	Disabled      bool     `json:"disabled,omitempty"`
	AllowTools    []string `json:"allow_tools,omitempty"`
	DenyTools     []string `json:"deny_tools,omitempty"`
	AskTools      []string `json:"ask_tools,omitempty"`
	CacheTools    []string `json:"cache_tools,omitempty"`
	EnvKeys       []string `json:"env_keys,omitempty"`
	HeaderKeys    []string `json:"header_keys,omitempty"`
}

// DashboardState is returned by GET /api/state and pushed over GET /api/stream for the embedded Web Console.
type DashboardState struct {
	Name            string             `json:"name"`
	Version         string             `json:"version"`
	StartedAt       time.Time          `json:"started_at"`
	UptimeSec       int64              `json:"uptime_sec"`
	ConfigPath      string             `json:"config_path,omitempty"`
	ConfigWritable  bool               `json:"config_writable"`
	MCPHTTPEnabled  bool               `json:"mcp_http_enabled"`
	MaxRunning      int                `json:"max_running_servers"`
	LoopThreshold   int                `json:"loop_threshold"`
	Servers         []DashboardServer  `json:"servers"`
	DisabledServers []DashboardServer  `json:"disabled_servers,omitempty"`
	Tokens          catalog.TokenStats `json:"tokens"`
	Guard            guard.Stats        `json:"guard"`
	Cache            CacheStats         `json:"cache"`
	PendingApprovals []PendingApproval  `json:"pending_approvals"`
	Profiles         []ProfileSummary   `json:"profiles,omitempty"`
	Events           []Event            `json:"events"`
	LogCount        int                `json:"log_count"`
	LogSeq          uint64             `json:"log_seq"`
}

func sanitizeTargetURL(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return rawURL
	}
	u.User = nil
	if u.RawQuery != "" {
		q := u.Query()
		keys := make([]string, 0, len(q))
		for k := range q {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, url.QueryEscape(k)+"=••••")
		}
		u.RawQuery = strings.Join(parts, "&")
	}
	return u.String()
}

func sortedMapKeys(m map[string]string) []string {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// DashboardSnapshot collects a consistent read-only snapshot of gateway state for the Web Console.
func (g *Gateway) DashboardSnapshot() DashboardState {
	return g.dashboardSnapshot(false)
}

func (g *Gateway) dashboardSnapshot(mcpHTTPEnabled bool) DashboardState {
	stats := g.pool.Stats()
	servers := make([]DashboardServer, 0, len(stats))
	for _, st := range stats {
		sc, _, ok := g.getServerConfig(st.Name)
		if !ok || sc.Disabled {
			continue
		}
		target := sc.Command
		if sc.IsRemote() {
			target = sanitizeTargetURL(sc.URL)
		}
		quarantinedTools := 0
		if sc.PinToolsEnabled() {
			quarantinedTools = g.catalog.UnpinnedOrDriftedCount(st.Name)
		}
		servers = append(servers, DashboardServer{
			ServerStats:      st,
			Description:      sc.Description,
			Tags:             sc.Tags,
			CachedTools:      g.catalog.ToolCount(st.Name),
			QuarantinedTools: quarantinedTools,
			PinTools:         sc.PinToolsEnabled(),
			Target:        target,
			IdleTimeout:   sc.IdleTimeout.Duration.String(),
			MaxConcurrent: sc.MaxConcurrent,
			ValidateArgs:  sc.ValidateArgsEnabled(),
			RedactSecrets: sc.RedactSecretsEnabled(),
			InheritEnv:    sc.InheritEnvEnabled(),
			AllowTools:    sc.AllowTools,
			DenyTools:     sc.DenyTools,
			AskTools:      sc.AskTools,
			CacheTools:    sc.CacheTools,
			EnvKeys:       sortedMapKeys(sc.Env),
			HeaderKeys:    sortedMapKeys(sc.Headers),
		})
	}

	g.cfgMu.RLock()
	cfgPath := g.cfgPath
	maxRunning := 0
	loopThreshold := 0
	var disabledServers []DashboardServer
	if g.cfg != nil {
		maxRunning = g.cfg.MaxRunningServers
		loopThreshold = g.cfg.LoopThreshold
		var dNames []string
		for name, sc := range g.cfg.Servers {
			if sc.Disabled {
				dNames = append(dNames, name)
			}
		}
		sort.Strings(dNames)
		for _, name := range dNames {
			sc := g.cfg.Servers[name]
			target := sc.Command
			if sc.IsRemote() {
				target = sanitizeTargetURL(sc.URL)
			}
			disabledServers = append(disabledServers, DashboardServer{
				ServerStats: pool.ServerStats{
					Name:         name,
					Transport:    sc.Transport(),
					State:        pool.StateStopped,
					KeepWarm:     sc.KeepWarm,
					CircuitState: pool.CircuitClosed,
				},
				Description:   sc.Description,
				Tags:          sc.Tags,
				Target:        target,
				IdleTimeout:   sc.IdleTimeout.Duration.String(),
				MaxConcurrent: sc.MaxConcurrent,
				ValidateArgs:  sc.ValidateArgsEnabled(),
				RedactSecrets: sc.RedactSecretsEnabled(),
				InheritEnv:    sc.InheritEnvEnabled(),
				Disabled:      true,
				AllowTools:    sc.AllowTools,
				DenyTools:     sc.DenyTools,
				AskTools:      sc.AskTools,
				CacheTools:    sc.CacheTools,
				EnvKeys:       sortedMapKeys(sc.Env),
				HeaderKeys:    sortedMapKeys(sc.Headers),
			})
		}
	}
	g.cfgMu.RUnlock()

	return DashboardState{
		Name:            ServerName,
		Version:         ServerVersion,
		StartedAt:       g.startedAt,
		UptimeSec:       int64(time.Since(g.startedAt).Seconds()),
		ConfigPath:      cfgPath,
		ConfigWritable:  cfgPath != "",
		MCPHTTPEnabled:  mcpHTTPEnabled,
		MaxRunning:      maxRunning,
		LoopThreshold:   loopThreshold,
		Servers:         servers,
		DisabledServers: disabledServers,
		Tokens:          g.catalog.TokenSavings(),
		Guard:            g.guard.Snapshot(),
		Cache:            g.cache.Snapshot(),
		PendingApprovals: g.approvals.Pending(),
		Profiles:         g.profileSummaries(),
		Events:           g.events.Recent(100),
		LogCount:        g.logs.Count(),
		LogSeq:          g.logs.Seq(),
	}
}

func marshalJSONNoEscapeBytes(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func (g *Gateway) registerUIRoutes(mux *http.ServeMux, opts HTTPOptions, mcpHTTPEnabled bool) {
	serveHTML := func(w http.ResponseWriter, r *http.Request) {
		setWriteDeadline(w, 30*time.Second)
		if !allowedHostHeader(r.Host, opts.AllowedHosts) {
			http.Error(w, "forbidden Host header", http.StatusForbidden)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'")
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		_, _ = w.Write(uiIndexHTML)
	}

	mux.HandleFunc("/ui", func(w http.ResponseWriter, r *http.Request) {
		serveHTML(w, r)
	})
	mux.HandleFunc("/ui/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ui/" {
			http.NotFound(w, r)
			return
		}
		serveHTML(w, r)
	})

	guardAPI := func(w http.ResponseWriter, r *http.Request, allowedMethod string) bool {
		if !allowedHostHeader(r.Host, opts.AllowedHosts) {
			writeAPIError(w, http.StatusForbidden, "forbidden Host header")
			return false
		}
		if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" && !allowedConsoleOriginWithHosts(origin, r.Host, opts.AllowedHosts) {
			writeAPIError(w, http.StatusForbidden, "forbidden Origin header")
			return false
		}
		if r.Method != allowedMethod {
			w.Header().Set("Allow", allowedMethod)
			writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
			return false
		}
		if opts.AuthToken != "" && !authorizedBearer(r.Header.Get("Authorization"), opts.AuthToken) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="mcplazy"`)
			writeAPIError(w, http.StatusUnauthorized, "unauthorized")
			return false
		}
		if allowedMethod == http.MethodPost {
			ct := strings.ToLower(r.Header.Get("Content-Type"))
			if !strings.Contains(ct, "application/json") && r.Header.Get("X-Requested-With") != "mcplazy-ui" {
				writeAPIError(w, http.StatusBadRequest, "POST requires application/json or X-Requested-With header")
				return false
			}
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		return true
	}

	mux.HandleFunc("/api/state", func(w http.ResponseWriter, r *http.Request) {
		if !guardAPI(w, r, http.MethodGet) {
			return
		}
		setWriteDeadline(w, 30*time.Second)
		writeJSONNoEscape(w, g.dashboardSnapshot(mcpHTTPEnabled))
	})

	// Real-time Server-Sent Events stream for instant dashboard updates (coalesced + 5s heartbeat).
	mux.HandleFunc("/api/stream", func(w http.ResponseWriter, r *http.Request) {
		if !guardAPI(w, r, http.MethodGet) {
			return
		}
		flusher, ok := w.(http.Flusher)
		if !ok {
			writeAPIError(w, http.StatusInternalServerError, "streaming unsupported")
			return
		}
		subCh, unsub, ok := g.hub.Subscribe()
		if !ok {
			writeAPIError(w, http.StatusServiceUnavailable, "too many active console streams")
			return
		}
		defer unsub()

		setWriteDeadline(w, 0)
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache, no-store")
		w.Header().Set("Connection", "keep-alive")
		w.Header().Set("X-Accel-Buffering", "no")

		sendState := func() bool {
			b, err := marshalJSONNoEscapeBytes(g.dashboardSnapshot(mcpHTTPEnabled))
			if err != nil {
				return true
			}
			if _, err := fmt.Fprintf(w, "event: state\ndata: %s\n\n", b); err != nil {
				return false
			}
			flusher.Flush()
			return true
		}

		if !sendState() {
			return
		}

		const minPushGap = 120 * time.Millisecond
		lastPush := time.Now()
		heartbeat := time.NewTicker(5 * time.Second)
		defer heartbeat.Stop()

		var coalesceTimer *time.Timer
		var coalesceC <-chan time.Time
		stopCoalesce := func() {
			if coalesceTimer != nil {
				if !coalesceTimer.Stop() {
					select {
					case <-coalesceTimer.C:
					default:
					}
				}
				coalesceTimer = nil
				coalesceC = nil
			}
		}
		defer stopCoalesce()

		for {
			select {
			case <-r.Context().Done():
				return
			case <-g.closeCh:
				return
			case _, open := <-subCh:
				if !open {
					return
				}
				elapsed := time.Since(lastPush)
				if elapsed >= minPushGap {
					stopCoalesce()
					lastPush = time.Now()
					if !sendState() {
						return
					}
				} else if coalesceTimer == nil {
					coalesceTimer = time.NewTimer(minPushGap - elapsed)
					coalesceC = coalesceTimer.C
				}
			case <-coalesceC:
				coalesceTimer = nil
				coalesceC = nil
				lastPush = time.Now()
				if !sendState() {
					return
				}
			case <-heartbeat.C:
				stopCoalesce()
				lastPush = time.Now()
				if !sendState() {
					return
				}
			}
		}
	})

	mux.HandleFunc("/api/tools", func(w http.ResponseWriter, r *http.Request) {
		if !guardAPI(w, r, http.MethodGet) {
			return
		}
		setWriteDeadline(w, 30*time.Second)
		q := r.URL.Query().Get("q")
		srv := r.URL.Query().Get("server")
		limit := 50
		if rawLim := r.URL.Query().Get("limit"); rawLim != "" {
			if n, err := strconv.Atoi(rawLim); err == nil && n > 0 {
				limit = n
			}
		}
		if limit > 200 {
			limit = 200
		}
		results := g.catalog.SearchReadOnly(q, srv, true, limit)
		for i := range results {
			if sc, _, ok := g.getServerConfig(results[i].Server); ok {
				results[i].Quarantined = sc.PinToolsEnabled() && results[i].PinStatus != "pinned"
			}
		}
		writeJSONNoEscape(w, map[string]any{
			"tools": results,
		})
	})

	mux.HandleFunc("/api/tools/types", func(w http.ResponseWriter, r *http.Request) {
		if !guardAPI(w, r, http.MethodGet) {
			return
		}
		setWriteDeadline(w, 30*time.Second)
		srv := strings.TrimSpace(r.URL.Query().Get("server"))
		prof := strings.TrimSpace(r.URL.Query().Get("profile"))
		dts, err := g.ExportTypeScript(srv, prof)
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, err.Error())
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, dts)
	})

	mux.HandleFunc("/api/approvals", func(w http.ResponseWriter, r *http.Request) {
		if !guardAPI(w, r, http.MethodGet) {
			return
		}
		setWriteDeadline(w, 30*time.Second)
		writeJSONNoEscape(w, map[string]any{
			"pending": g.approvals.Pending(),
		})
	})

	mux.HandleFunc("/api/approvals/decide", func(w http.ResponseWriter, r *http.Request) {
		if !guardAPI(w, r, http.MethodPost) {
			return
		}
		setWriteDeadline(w, 30*time.Second)
		var body struct {
			ID        string          `json:"id"`
			Decision  string          `json:"decision"` // "allow" or "deny"
			Reason    string          `json:"reason,omitempty"`
			Arguments json.RawMessage `json:"arguments,omitempty"`
		}
		tooLarge, err := decodeBoundedJSON(w, r, 256*1024, &body, false)
		if tooLarge {
			writeAPIError(w, http.StatusRequestEntityTooLarge, "request body exceeds 256 KiB limit")
			return
		}
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
			return
		}
		dec := strings.ToLower(strings.TrimSpace(body.Decision))
		if dec != "allow" && dec != "deny" {
			writeAPIError(w, http.StatusBadRequest, `decision must be "allow" or "deny"`)
			return
		}
		if err := g.DecideApproval(body.ID, dec == "allow", body.Reason, body.Arguments); err != nil {
			writeAPIError(w, http.StatusNotFound, err.Error())
			return
		}
		writeJSONNoEscape(w, map[string]any{"ok": true, "id": strings.TrimSpace(body.ID), "decision": dec})
	})

	mux.HandleFunc("/api/tools/invoke", func(w http.ResponseWriter, r *http.Request) {
		if !guardAPI(w, r, http.MethodPost) {
			return
		}
		var body struct {
			Server    string          `json:"server"`
			Tool      string          `json:"tool"`
			Arguments json.RawMessage `json:"arguments"`
		}
		const maxInvokeBody = 1 << 20
		rawBody, tooLarge, readErr := readBoundedBody(w, r, maxInvokeBody, 30*time.Second)
		if readErr != nil {
			writeAPIError(w, http.StatusBadRequest, "read request body failed: "+readErr.Error())
			return
		}
		if tooLarge {
			writeAPIError(w, http.StatusRequestEntityTooLarge, "request body exceeds 1 MiB limit")
			return
		}
		if err := json.Unmarshal(rawBody, &body); err != nil {
			writeAPIError(w, http.StatusBadRequest, "invalid JSON request body: "+err.Error())
			return
		}
		if body.Server == "" || body.Tool == "" {
			writeAPIError(w, http.StatusBadRequest, "request body must contain server and tool")
			return
		}
		out := g.InvokeTool(r.Context(), body.Server, body.Tool, body.Arguments)
		writeJSONNoEscape(w, out)
	})

	mux.HandleFunc("/api/servers/stop", func(w http.ResponseWriter, r *http.Request) {
		if !guardAPI(w, r, http.MethodPost) {
			return
		}
		setWriteDeadline(w, 30*time.Second)
		var body struct {
			Server string `json:"server"`
		}
		tooLarge, err := decodeBoundedJSON(w, r, 4096, &body, false)
		if tooLarge {
			writeAPIError(w, http.StatusRequestEntityTooLarge, "request body exceeds limit")
			return
		}
		if err != nil || body.Server == "" {
			writeAPIError(w, http.StatusBadRequest, "request body must contain server")
			return
		}
		stopped, err := g.StopServer(body.Server)
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSONNoEscape(w, map[string]any{"stopped": stopped})
	})

	mux.HandleFunc("/api/servers/sync", func(w http.ResponseWriter, r *http.Request) {
		if !guardAPI(w, r, http.MethodPost) {
			return
		}
		var body struct {
			Server string `json:"server"`
		}
		tooLarge, err := decodeBoundedJSON(w, r, 4096, &body, true)
		if tooLarge {
			writeAPIError(w, http.StatusRequestEntityTooLarge, "request body exceeds limit")
			return
		}
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, "invalid JSON request body")
			return
		}
		if body.Server == "" || body.Server == "*" {
			counts, errs := g.SyncAllLive(r.Context())
			if len(counts) == 0 && len(errs) > 0 {
				errKeys := sortedMapKeys(errs)
				first := errKeys[0]
				writeAPIError(w, http.StatusInternalServerError, first+": "+errs[first])
				return
			}
			resp := map[string]any{"counts": counts}
			if len(errs) > 0 {
				resp["errors"] = errs
			}
			writeJSONNoEscape(w, resp)
			return
		}
		n, err := g.SyncServer(r.Context(), body.Server)
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSONNoEscape(w, map[string]any{"server": body.Server, "tools": n})
	})

	mux.HandleFunc("/api/servers/pin", func(w http.ResponseWriter, r *http.Request) {
		if !guardAPI(w, r, http.MethodPost) {
			return
		}
		setWriteDeadline(w, 30*time.Second)
		var body struct {
			Server string `json:"server"`
		}
		tooLarge, err := decodeBoundedJSON(w, r, 4096, &body, false)
		if tooLarge {
			writeAPIError(w, http.StatusRequestEntityTooLarge, "request body exceeds limit")
			return
		}
		if err != nil || strings.TrimSpace(body.Server) == "" {
			writeAPIError(w, http.StatusBadRequest, "request body must contain server")
			return
		}
		n, err := g.ApproveServerPins(strings.TrimSpace(body.Server))
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSONNoEscape(w, map[string]any{"server": strings.TrimSpace(body.Server), "pinned_tools": n})
	})

	mux.HandleFunc("/api/reload", func(w http.ResponseWriter, r *http.Request) {
		if !guardAPI(w, r, http.MethodPost) {
			return
		}
		setWriteDeadline(w, 30*time.Second)
		added, updated, removed, err := g.ReloadConfig("")
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSONNoEscape(w, map[string]any{
			"reloaded": true,
			"added":    added,
			"updated":  updated,
			"removed":  removed,
		})
	})

	mux.HandleFunc("/api/events/clear", func(w http.ResponseWriter, r *http.Request) {
		if !guardAPI(w, r, http.MethodPost) {
			return
		}
		setWriteDeadline(w, 30*time.Second)
		g.events.Clear()
		writeJSONNoEscape(w, map[string]any{"cleared": true})
	})

	mux.HandleFunc("/api/logs", func(w http.ResponseWriter, r *http.Request) {
		if !guardAPI(w, r, http.MethodGet) {
			return
		}
		setWriteDeadline(w, 30*time.Second)
		srv := r.URL.Query().Get("server")
		q := r.URL.Query().Get("q")
		limit := 200
		if rawLim := r.URL.Query().Get("limit"); rawLim != "" {
			if n, err := strconv.Atoi(rawLim); err == nil && n > 0 {
				limit = n
			}
		}
		if limit > defaultLogCapacity {
			limit = defaultLogCapacity
		}
		writeJSONNoEscape(w, map[string]any{
			"logs": g.logs.Recent(srv, q, limit),
		})
	})

	mux.HandleFunc("/api/logs/clear", func(w http.ResponseWriter, r *http.Request) {
		if !guardAPI(w, r, http.MethodPost) {
			return
		}
		setWriteDeadline(w, 30*time.Second)
		g.logs.Clear()
		writeJSONNoEscape(w, map[string]any{"cleared": true})
	})

	// Config CRUD endpoints (secret-safe, atomic save + hot-reload).
	mux.HandleFunc("/api/config/server", func(w http.ResponseWriter, r *http.Request) {
		setWriteDeadline(w, 30*time.Second)
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			w.Header().Set("Allow", "GET, POST")
			writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		if r.Method == http.MethodGet {
			if !guardAPI(w, r, http.MethodGet) {
				return
			}
			name := strings.TrimSpace(r.URL.Query().Get("name"))
			if name == "" {
				writeAPIError(w, http.StatusBadRequest, "missing query parameter: name")
				return
			}
			ed, err := g.GetEditableServerConfig(name)
			if err != nil {
				writeAPIError(w, http.StatusNotFound, err.Error())
				return
			}
			writeJSONNoEscape(w, ed)
			return
		}
		if !guardAPI(w, r, http.MethodPost) {
			return
		}
		var req UpsertServerRequest
		rawBody, tooLarge, readErr := readBoundedBody(w, r, 256*1024, 30*time.Second)
		if readErr != nil {
			writeAPIError(w, http.StatusBadRequest, "read request body failed: "+readErr.Error())
			return
		}
		if tooLarge {
			writeAPIError(w, http.StatusRequestEntityTooLarge, "request body exceeds 256 KiB limit")
			return
		}
		if err := json.Unmarshal(rawBody, &req); err != nil {
			writeAPIError(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
			return
		}
		if err := g.UpsertServer(req); err != nil {
			writeAPIError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSONNoEscape(w, map[string]any{"saved": true, "name": strings.TrimSpace(req.Name)})
	})

	mux.HandleFunc("/api/config/server/delete", func(w http.ResponseWriter, r *http.Request) {
		if !guardAPI(w, r, http.MethodPost) {
			return
		}
		setWriteDeadline(w, 30*time.Second)
		var body struct {
			Server string `json:"server"`
		}
		tooLarge, err := decodeBoundedJSON(w, r, 4096, &body, false)
		if tooLarge {
			writeAPIError(w, http.StatusRequestEntityTooLarge, "request body exceeds limit")
			return
		}
		if err != nil || strings.TrimSpace(body.Server) == "" {
			writeAPIError(w, http.StatusBadRequest, "request body must contain server")
			return
		}
		if err := g.DeleteServer(strings.TrimSpace(body.Server)); err != nil {
			writeAPIError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSONNoEscape(w, map[string]any{"deleted": strings.TrimSpace(body.Server)})
	})

	mux.HandleFunc("/api/config/server/toggle", func(w http.ResponseWriter, r *http.Request) {
		if !guardAPI(w, r, http.MethodPost) {
			return
		}
		setWriteDeadline(w, 30*time.Second)
		var body struct {
			Server   string `json:"server"`
			Disabled bool   `json:"disabled"`
		}
		tooLarge, err := decodeBoundedJSON(w, r, 4096, &body, false)
		if tooLarge {
			writeAPIError(w, http.StatusRequestEntityTooLarge, "request body exceeds limit")
			return
		}
		if err != nil || strings.TrimSpace(body.Server) == "" {
			writeAPIError(w, http.StatusBadRequest, "request body must contain server")
			return
		}
		if err := g.ToggleServerDisabled(strings.TrimSpace(body.Server), body.Disabled); err != nil {
			writeAPIError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSONNoEscape(w, map[string]any{"server": strings.TrimSpace(body.Server), "disabled": body.Disabled})
	})

	mux.HandleFunc("/api/config/server/policy", func(w http.ResponseWriter, r *http.Request) {
		if !guardAPI(w, r, http.MethodPost) {
			return
		}
		setWriteDeadline(w, 30*time.Second)
		var body struct {
			Server     string    `json:"server"`
			AllowTools []string  `json:"allow_tools"`
			DenyTools  []string  `json:"deny_tools"`
			AskTools   *[]string `json:"ask_tools,omitempty"`
		}
		tooLarge, err := decodeBoundedJSON(w, r, 64*1024, &body, false)
		if tooLarge {
			writeAPIError(w, http.StatusRequestEntityTooLarge, "request body exceeds limit")
			return
		}
		if err != nil || strings.TrimSpace(body.Server) == "" {
			writeAPIError(w, http.StatusBadRequest, "request body must contain server")
			return
		}
		if err := g.SetServerToolPolicyWithAsk(strings.TrimSpace(body.Server), body.AllowTools, body.DenyTools, body.AskTools); err != nil {
			writeAPIError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSONNoEscape(w, map[string]any{"updated": true, "server": strings.TrimSpace(body.Server)})
	})

	mux.HandleFunc("/api/config/import", func(w http.ResponseWriter, r *http.Request) {
		if !guardAPI(w, r, http.MethodPost) {
			return
		}
		setWriteDeadline(w, 30*time.Second)
		rawBody, tooLarge, readErr := readBoundedBody(w, r, 512*1024, 30*time.Second)
		if readErr != nil {
			writeAPIError(w, http.StatusBadRequest, "read request body failed: "+readErr.Error())
			return
		}
		if tooLarge {
			writeAPIError(w, http.StatusRequestEntityTooLarge, "import payload exceeds 512 KiB limit")
			return
		}
		trimmed := bytes.TrimSpace(bytes.TrimPrefix(rawBody, []byte{0xEF, 0xBB, 0xBF}))
		if len(trimmed) == 0 || trimmed[0] != '{' {
			writeAPIError(w, http.StatusBadRequest, "request body must contain valid json object")
			return
		}

		// Support both {"json": <mcp-config>, "overwrite": bool} and direct {"mcpServers": ...} / {"servers": ...} payloads.
		var top map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &top); err != nil {
			writeAPIError(w, http.StatusBadRequest, "request body must contain valid json object")
			return
		}
		importPayload := trimmed
		overwrite := r.URL.Query().Get("overwrite") == "true" || r.URL.Query().Get("overwrite") == "1"
		if rawWrapped, hasJSON := top["json"]; hasJSON && len(top) <= 2 {
			isWrapper := true
			for k := range top {
				if k != "json" && k != "overwrite" {
					isWrapper = false
					break
				}
			}
			if isWrapper {
				importPayload = bytes.TrimSpace(rawWrapped)
				if rawOw, ok := top["overwrite"]; ok {
					var ow bool
					if err := json.Unmarshal(rawOw, &ow); err == nil {
						overwrite = ow
					}
				}
			}
		}
		if len(importPayload) == 0 || importPayload[0] != '{' {
			writeAPIError(w, http.StatusBadRequest, "request body must contain valid json object")
			return
		}

		imported, skipped, err := g.ImportServers(importPayload, overwrite)
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSONNoEscape(w, map[string]any{
			"imported": imported,
			"skipped":  skipped,
		})
	})
}

func writeAPIError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(map[string]string{"error": msg})
}

// UIHandler returns an http.Handler serving only the embedded Web Console (/ui, /api/*, /healthz).
// Used when running -ui alongside stdio mode without exposing the /mcp HTTP transport.
func (g *Gateway) UIHandler(opts HTTPOptions) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", serveHealthz)
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) { g.serveMetrics(w, r, opts) })
	mux.HandleFunc("/favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	g.registerUIRoutes(mux, opts, false)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		if !allowedHostHeader(r.Host, opts.AllowedHosts) {
			http.Error(w, "forbidden Host header", http.StatusForbidden)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		http.Redirect(w, r, "/ui/", http.StatusFound)
	})
	return mux
}

// ServeUI runs the standalone embedded Web Console HTTP server until ctx is cancelled.
func (g *Gateway) ServeUI(ctx context.Context, addr string, opts HTTPOptions) error {
	return serveListener(ctx, addr, g.UIHandler(opts), opts.OnListen)
}
