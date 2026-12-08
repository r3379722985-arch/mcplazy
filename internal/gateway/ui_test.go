package gateway

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/r3379722985-arch/mcplazy/internal/catalog"
	"github.com/r3379722985-arch/mcplazy/internal/config"
	"github.com/r3379722985-arch/mcplazy/internal/jsonrpc"
)

func TestWebConsoleAPIAuthSecurityAndReadOnlyTools(t *testing.T) {
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "config.json")
	rawCfg, _ := json.MarshalIndent(map[string]any{
		"cachePath": "tools_cache.json",
		"mcpServers": map[string]any{
			"demo": map[string]any{
				"description": "Demo server for console",
				"command":     os.Args[0],
				"args":        []string{"-test.run=TestHelperProcess", "--"},
				"env":         map[string]string{"GO_WANT_GW_MOCK": "1"},
			},
		},
	}, "", "  ")
	if err := os.WriteFile(cfgPath, rawCfg, 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("Load config: %v", err)
	}

	var stderr bytes.Buffer
	gw := NewWithConfigPath(cfg, cfgPath, &stderr)
	defer gw.Close()

	// Seed tools via SyncServer and trigger one real invoke + one validation reject to populate events.
	if n, err := gw.SyncServer(context.Background(), "demo"); err != nil || n == 0 {
		t.Fatalf("SyncServer failed: n=%d err=%v", n, err)
	}
	_ = gw.HandleMessage(context.Background(), &jsonrpc.Message{
		JSONRPC: jsonrpc.Version,
		ID:      json.RawMessage("1"),
		Method:  "tools/call",
		Params:  json.RawMessage(`{"name":"invoke_tool","arguments":{"server":"demo","tool":"strict_tool","arguments":{}}}`),
	})

	ts := httptest.NewServer(gw.HTTPHandler(HTTPOptions{AuthToken: "tok123"}))
	defer ts.Close()

	// 1. GET /ui/ serves HTML with CSP and X-Frame-Options headers (no auth required for static shell).
	uiResp, err := http.Get(ts.URL + "/ui/")
	if err != nil || uiResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /ui/ failed: resp=%v err=%v", uiResp, err)
	}
	if uiResp.Header.Get("X-Frame-Options") != "DENY" || uiResp.Header.Get("Content-Security-Policy") == "" {
		t.Fatalf("missing security headers on /ui/: %+v", uiResp.Header)
	}
	_ = uiResp.Body.Close()

	// 2. GET / with Accept: text/html redirects to /ui/; non-HTML GET / still returns 405 for MCP clients.
	noRedirectClient := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse },
	}
	htmlReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/", nil)
	htmlReq.Header.Set("Accept", "text/html,application/xhtml+xml")
	htmlResp, err := noRedirectClient.Do(htmlReq)
	if err != nil {
		t.Fatalf("GET / html failed: %v", err)
	}
	if htmlResp.StatusCode != http.StatusFound || htmlResp.Header.Get("Location") != "/ui/" {
		t.Fatalf("expected GET / text/html redirect to /ui/, got status=%d loc=%q", htmlResp.StatusCode, htmlResp.Header.Get("Location"))
	}
	_ = htmlResp.Body.Close()

	mcpGetReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/", nil)
	mcpGetReq.Header.Set("Authorization", "Bearer tok123")
	mcpGetReq.Header.Set("Accept", "application/json")
	mcpGetResp, err := noRedirectClient.Do(mcpGetReq)
	if err != nil {
		t.Fatalf("GET / mcp failed: %v", err)
	}
	if mcpGetResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected non-HTML GET / to return 405, got %d", mcpGetResp.StatusCode)
	}
	_ = mcpGetResp.Body.Close()

	// 3. /api/state requires auth & rejects untrusted Origin.
	unauthResp, err := http.Get(ts.URL + "/api/state")
	if err != nil || unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on /api/state without token, got %v err=%v", unauthResp, err)
	}
	_ = unauthResp.Body.Close()

	evilReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/state", nil)
	evilReq.Header.Set("Authorization", "Bearer tok123")
	evilReq.Header.Set("Origin", "https://evil.example.com")
	evilResp, err := ts.Client().Do(evilReq)
	if err != nil || evilResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for untrusted Origin on /api/state, got %v err=%v", evilResp, err)
	}
	_ = evilResp.Body.Close()

	// 4. Authenticated /api/state returns servers, guard, tokens, and recent events.
	stReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/state", nil)
	stReq.Header.Set("Authorization", "Bearer tok123")
	stResp, err := ts.Client().Do(stReq)
	if err != nil || stResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/state failed: %v err=%v", stResp, err)
	}
	var st DashboardState
	if err := json.NewDecoder(stResp.Body).Decode(&st); err != nil {
		t.Fatalf("decode /api/state: %v", err)
	}
	_ = stResp.Body.Close()
	if len(st.Servers) != 1 || st.Servers[0].Name != "demo" || st.Guard.ValidationRejects != 1 || len(st.Events) < 2 {
		t.Fatalf("unexpected /api/state snapshot: %+v", st)
	}

	// 5. GET /api/tools must return schemas WITHOUT polluting TokenSavings().LoadedSchemaTokens!
	loadedBefore := gw.Catalog().TokenSavings().LoadedSchemaTokens
	toolsReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/tools?q=strict", nil)
	toolsReq.Header.Set("Authorization", "Bearer tok123")
	toolsResp, err := ts.Client().Do(toolsReq)
	if err != nil || toolsResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/tools failed: %v err=%v", toolsResp, err)
	}
	var tPayload struct {
		Tools []map[string]any `json:"tools"`
	}
	if err := json.NewDecoder(toolsResp.Body).Decode(&tPayload); err != nil {
		t.Fatalf("decode /api/tools: %v", err)
	}
	_ = toolsResp.Body.Close()
	if len(tPayload.Tools) != 1 || tPayload.Tools[0]["name"] != "strict_tool" {
		t.Fatalf("unexpected /api/tools response: %+v", tPayload)
	}
	if gw.Catalog().TokenSavings().LoadedSchemaTokens != loadedBefore {
		t.Fatalf("console /api/tools polluted LoadedSchemaTokens: before=%d after=%d", loadedBefore, gw.Catalog().TokenSavings().LoadedSchemaTokens)
	}

	// 6. POST /api/reload and POST /api/events/clear work with auth + JSON content-type.
	relReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/reload", strings.NewReader("{}"))
	relReq.Header.Set("Authorization", "Bearer tok123")
	relReq.Header.Set("Content-Type", "application/json")
	relResp, err := ts.Client().Do(relReq)
	if err != nil || relResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/reload failed: %v err=%v", relResp, err)
	}
	_ = relResp.Body.Close()

	// 7. DisableUI hides /ui/ and /api/state (returns 404).
	headless := httptest.NewServer(gw.HTTPHandler(HTTPOptions{DisableUI: true}))
	defer headless.Close()
	hResp, err := http.Get(headless.URL + "/ui/")
	if err != nil || hResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for /ui/ when DisableUI=true, got %v err=%v", hResp, err)
	}
	_ = hResp.Body.Close()

	// 8. Standalone UIHandler exposes /ui/ but does NOT expose /mcp.
	standaloneUI := httptest.NewServer(gw.UIHandler(HTTPOptions{}))
	defer standaloneUI.Close()
	sResp, err := http.Get(standaloneUI.URL + "/ui/")
	if err != nil || sResp.StatusCode != http.StatusOK {
		t.Fatalf("standalone UI /ui/ failed: resp=%v err=%v", sResp, err)
	}
	_ = sResp.Body.Close()
	noMcpResp, err := http.Post(standaloneUI.URL+"/mcp", "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	if err != nil || noMcpResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for /mcp on standalone UIHandler, got resp=%v err=%v", noMcpResp, err)
	}
	_ = noMcpResp.Body.Close()
}

func TestWebConsoleSyncAllPreservesRunningAndOriginLANPolicy(t *testing.T) {
	tmpDir := t.TempDir()
	cfg := &config.Config{
		CachePath: filepath.Join(tmpDir, "tools_cache.json"),
		Servers: map[string]config.ServerConfig{
			"demo": {
				Command: os.Args[0],
				Args:    []string{"-test.run=TestHelperProcess", "--"},
				Env:     map[string]string{"GO_WANT_GW_MOCK": "1"},
			},
		},
	}
	cfg.ApplyDefaults(tmpDir)

	var stderr bytes.Buffer
	gw := New(cfg, &stderr)
	defer gw.Close()

	// Warm up "demo" so it is actively running.
	if _, err := gw.Pool().Call(context.Background(), "demo", "tools/call", map[string]any{"name": "ping_tool"}); err != nil {
		t.Fatalf("warmup call failed: %v", err)
	}
	if !gw.Pool().IsRunning("demo") {
		t.Fatalf("expected demo to be running before sync")
	}

	ts := httptest.NewServer(gw.HTTPHandler(HTTPOptions{}))
	defer ts.Close()

	// 1. POST /api/servers/sync with malformed JSON must return 400.
	badSync, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/servers/sync", strings.NewReader("{bad"))
	badSync.Header.Set("Content-Type", "application/json")
	badResp, err := ts.Client().Do(badSync)
	if err != nil || badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on malformed sync body, got resp=%v err=%v", badResp, err)
	}
	_ = badResp.Body.Close()

	// 2. POST /api/servers/sync with "*" must sync tools WITHOUT stopping already-running "demo".
	syncReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/servers/sync", strings.NewReader(`{"server":"*"}`))
	syncReq.Header.Set("Content-Type", "application/json")
	syncResp, err := ts.Client().Do(syncReq)
	if err != nil || syncResp.StatusCode != http.StatusOK {
		t.Fatalf("sync all failed: resp=%v err=%v", syncResp, err)
	}
	_ = syncResp.Body.Close()
	if !gw.Pool().IsRunning("demo") {
		t.Fatalf("live console SyncAll unexpectedly stopped already-running server")
	}

	// 3. Verify allowedOrigin policy: LAN IP same-origin allowed, DNS-rebinding hostname blocked.
	if !allowedOrigin("http://192.168.1.50", "192.168.1.50:80") {
		t.Fatalf("expected same-origin LAN IP with default port to be allowed")
	}
	if !allowedOrigin("http://192.168.1.50:8787", "192.168.1.50:8787") {
		t.Fatalf("expected same-origin LAN IP literal to be allowed")
	}
	if allowedOrigin("http://evil.example.com:8787", "evil.example.com:8787") {
		t.Fatalf("expected non-loopback hostname (DNS rebinding risk) to be rejected")
	}
	if allowedOrigin("http://192.168.1.99:8787", "192.168.1.50:8787") {
		t.Fatalf("expected cross-origin LAN IP to be rejected")
	}
}

func TestWebConsolePlaygroundInvokeAndSanitizedConfig(t *testing.T) {
	tmpDir := t.TempDir()
	cfg := &config.Config{
		CachePath:      filepath.Join(tmpDir, "tools_cache.json"),
		SpillDir:       filepath.Join(tmpDir, "spill"),
		MaxResultBytes: 512,
		Servers: map[string]config.ServerConfig{
			"demo": {
				Command: os.Args[0],
				Args:    []string{"-test.run=TestHelperProcess", "--"},
				Env: map[string]string{
					"GO_WANT_GW_MOCK": "1",
					"SUPER_SECRET":    "sk-ant-do-not-expose-me-1234567890",
				},
				DenyTools: []string{"delete_*"},
			},
		},
	}
	cfg.ApplyDefaults(tmpDir)

	var stderr bytes.Buffer
	gw := New(cfg, &stderr)
	defer gw.Close()

	if _, err := gw.SyncServer(context.Background(), "demo"); err != nil {
		t.Fatalf("SyncServer failed: %v", err)
	}

	ts := httptest.NewServer(gw.HTTPHandler(HTTPOptions{}))
	defer ts.Close()

	// 1. /api/state exposes mcp_http_enabled=true and ONLY env key names, NEVER secret values!
	stResp, err := http.Get(ts.URL + "/api/state")
	if err != nil || stResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/state failed: resp=%v err=%v", stResp, err)
	}
	var stBody bytes.Buffer
	_, _ = stBody.ReadFrom(stResp.Body)
	_ = stResp.Body.Close()
	if strings.Contains(stBody.String(), "sk-ant-do-not-expose-me") {
		t.Fatalf("/api/state leaked secret env value!")
	}
	var st DashboardState
	if err := json.Unmarshal(stBody.Bytes(), &st); err != nil {
		t.Fatalf("decode state: %v", err)
	}
	if !st.MCPHTTPEnabled || len(st.Servers) != 1 || len(st.Servers[0].EnvKeys) != 2 {
		t.Fatalf("unexpected state metadata: mcp_http=%v servers=%+v", st.MCPHTTPEnabled, st.Servers)
	}

	// 2. Playground POST /api/tools/invoke rejects invalid schema at 0 cold starts.
	inv1, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/tools/invoke", strings.NewReader(`{"server":"demo","tool":"strict_tool","arguments":{}}`))
	inv1.Header.Set("Content-Type", "application/json")
	r1, err := ts.Client().Do(inv1)
	if err != nil || r1.StatusCode != http.StatusOK {
		t.Fatalf("invoke strict_tool failed: resp=%v err=%v", r1, err)
	}
	var out1 InvokeOutcome
	_ = json.NewDecoder(r1.Body).Decode(&out1)
	_ = r1.Body.Close()
	if out1.OK || out1.Status != "validation_rejected" {
		t.Fatalf("expected validation_rejected, got %+v", out1)
	}

	// 3. Playground POST /api/tools/invoke enforces policy (denyTools).
	inv2, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/tools/invoke", strings.NewReader(`{"server":"demo","tool":"delete_all","arguments":{}}`))
	inv2.Header.Set("Content-Type", "application/json")
	r2, err := ts.Client().Do(inv2)
	if err != nil || r2.StatusCode != http.StatusOK {
		t.Fatalf("invoke delete_all failed: resp=%v err=%v", r2, err)
	}
	var out2 InvokeOutcome
	_ = json.NewDecoder(r2.Body).Decode(&out2)
	_ = r2.Body.Close()
	if out2.OK || out2.Status != "policy_blocked" {
		t.Fatalf("expected policy_blocked, got %+v", out2)
	}

	// 4. Playground POST /api/tools/invoke runs real tool with secret redaction & spillover.
	inv3, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/tools/invoke", strings.NewReader(`{"server":"demo","tool":"secret_blob","arguments":{}}`))
	inv3.Header.Set("Content-Type", "application/json")
	r3, err := ts.Client().Do(inv3)
	if err != nil || r3.StatusCode != http.StatusOK {
		t.Fatalf("invoke secret_blob failed: resp=%v err=%v", r3, err)
	}
	var out3 InvokeOutcome
	_ = json.NewDecoder(r3.Body).Decode(&out3)
	_ = r3.Body.Close()
	if !out3.OK || out3.Redactions < 1 || !out3.Spilled || strings.Contains(string(out3.Result), "ghp_1234567890") {
		t.Fatalf("expected redacted+spilled outcome, got %+v", out3)
	}

	// 5. Standalone UIHandler reports mcp_http_enabled=false.
	uiOnly := httptest.NewServer(gw.UIHandler(HTTPOptions{}))
	defer uiOnly.Close()
	uResp, err := http.Get(uiOnly.URL + "/api/state")
	if err != nil || uResp.StatusCode != http.StatusOK {
		t.Fatalf("standalone /api/state failed: resp=%v err=%v", uResp, err)
	}
	var uSt DashboardState
	_ = json.NewDecoder(uResp.Body).Decode(&uSt)
	_ = uResp.Body.Close()
	if uSt.MCPHTTPEnabled {
		t.Fatalf("expected mcp_http_enabled=false on standalone UIHandler")
	}
}

func TestWebConsoleStderrLogCaptureRedactionAndFavicon(t *testing.T) {
	tmpDir := t.TempDir()
	cfg := &config.Config{
		CachePath: filepath.Join(tmpDir, "tools_cache.json"),
		Servers: map[string]config.ServerConfig{
			"demo": {
				Command: os.Args[0],
				Args:    []string{"-test.run=TestHelperProcess", "--"},
				Env:     map[string]string{"GO_WANT_GW_MOCK": "1"},
			},
		},
	}
	cfg.ApplyDefaults(tmpDir)

	var stderr bytes.Buffer
	gw := New(cfg, &stderr)
	defer gw.Close()

	// Simulate downstream stderr output containing a secret token.
	_, _ = gw.logs.Write([]byte("[demo] ERROR failed auth token=ghp_1234567890abcdefghijklmnop\n[other] info boot ok\n"))

	ts := httptest.NewServer(gw.HTTPHandler(HTTPOptions{}))
	defer ts.Close()

	// 1. /favicon.ico returns 204 (no browser 404 noise).
	favResp, err := http.Get(ts.URL + "/favicon.ico")
	if err != nil || favResp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 on /favicon.ico, got resp=%v err=%v", favResp, err)
	}
	_ = favResp.Body.Close()

	// 2. GET /api/logs?server=demo returns filtered redacted log with level=error.
	lResp, err := http.Get(ts.URL + "/api/logs?server=demo")
	if err != nil || lResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/logs failed: resp=%v err=%v", lResp, err)
	}
	var lBody struct {
		Logs []LogEntry `json:"logs"`
	}
	if err := json.NewDecoder(lResp.Body).Decode(&lBody); err != nil {
		t.Fatalf("decode /api/logs: %v", err)
	}
	_ = lResp.Body.Close()
	if len(lBody.Logs) != 1 || lBody.Logs[0].Server != "demo" || lBody.Logs[0].Level != "error" {
		t.Fatalf("unexpected filtered logs: %+v", lBody.Logs)
	}
	if strings.Contains(lBody.Logs[0].Line, "ghp_1234567890") || !strings.Contains(lBody.Logs[0].Line, "[REDACTED:GITHUB_TOKEN]") {
		t.Fatalf("stderr log leaked unredacted secret: %q", lBody.Logs[0].Line)
	}
	if strings.Contains(stderr.String(), "ghp_1234567890") || !strings.Contains(stderr.String(), "[REDACTED:GITHUB_TOKEN]") {
		t.Fatalf("underlying stderr sink leaked unredacted secret: %q", stderr.String())
	}

	// 3. Non-object JSON-RPC payload returns -32600 Invalid Request.
	badResp, err := http.Post(ts.URL+"/mcp", "application/json", strings.NewReader(`123`))
	if err != nil || badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-object jsonrpc, got resp=%v err=%v", badResp, err)
	}
	var rpcErr jsonrpc.Message
	_ = json.NewDecoder(badResp.Body).Decode(&rpcErr)
	_ = badResp.Body.Close()
	if rpcErr.Error == nil || rpcErr.Error.Code != jsonrpc.CodeInvalidRequest {
		t.Fatalf("expected CodeInvalidRequest (-32600), got %+v", rpcErr.Error)
	}

	// 4. POST /api/logs/clear empties ring buffer.
	clrReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/logs/clear", strings.NewReader("{}"))
	clrReq.Header.Set("Content-Type", "application/json")
	clrResp, err := ts.Client().Do(clrReq)
	if err != nil || clrResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/logs/clear failed: resp=%v err=%v", clrResp, err)
	}
	_ = clrResp.Body.Close()
	if gw.logs.Count() != 0 {
		t.Fatalf("expected 0 logs after clear, got %d", gw.logs.Count())
	}
}

func TestLogBufferMultilineLargeChunkAndMonotonicSeq(t *testing.T) {
	var sink bytes.Buffer
	lb := newLogBuffer(&sink, 4, nil)

	// Write a >10 KiB multi-line burst in a single Write() call; all lines must be split cleanly.
	var burst strings.Builder
	for i := 0; i < 120; i++ {
		burst.WriteString("[demo] line_")
		burst.WriteString(strings.Repeat("x", 90))
		burst.WriteByte('\n')
	}
	if _, err := lb.Write([]byte(burst.String())); err != nil {
		t.Fatalf("logBuffer Write failed: %v", err)
	}
	if lb.Count() != 4 {
		t.Fatalf("expected ring count 4, got %d", lb.Count())
	}
	seqBefore := lb.Seq()
	if seqBefore != 120 {
		t.Fatalf("expected 120 individual lines parsed from >10KiB burst, got seq=%d", seqBefore)
	}
	// Appending one more line after ring is full must still increment Seq().
	_, _ = lb.Write([]byte("[demo] overflow_line\n"))
	if lb.Seq() != seqBefore+1 {
		t.Fatalf("expected seq to increment after ring wrap, got %d -> %d", seqBefore, lb.Seq())
	}
	// Clear() must also increment Seq() so UI tabs sync cleanly.
	seqBeforeClear := lb.Seq()
	lb.Clear()
	if lb.Count() != 0 || lb.Seq() != seqBeforeClear+1 {
		t.Fatalf("expected count=0 and seq=%d after Clear, got count=%d seq=%d", seqBeforeClear+1, lb.Count(), lb.Seq())
	}
}

func TestWebConsoleConfigCRUDSecretPreservationImportAndSSEStream(t *testing.T) {
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "config.json")
	initial := `{
		"cachePath": "tools_cache.json",
		"mcpServers": {
			"demo": {
				"description": "Original demo",
				"command": "echo",
				"args": ["hello"],
				"env": {
					"KEEP_SECRET": "sk-ant-super-secret-value-1234567890",
					"DROP_ME": "old"
				}
			}
		}
	}`
	if err := os.WriteFile(cfgPath, []byte(initial), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	var stderr bytes.Buffer
	gw := NewWithConfigPath(cfg, cfgPath, &stderr)
	defer gw.Close()

	ts := httptest.NewServer(gw.HTTPHandler(HTTPOptions{AuthToken: "adm"}))
	defer ts.Close()

	doJSON := func(method, path, body string) *http.Response {
		req, _ := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer adm")
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", method, path, err)
		}
		return resp
	}

	// 1. GET /api/config/server returns env_keys but NEVER leaks KEEP_SECRET value!
	gResp := doJSON(http.MethodGet, "/api/config/server?name=demo", "")
	var gBuf bytes.Buffer
	_, _ = gBuf.ReadFrom(gResp.Body)
	_ = gResp.Body.Close()
	if gResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/config/server status=%d body=%s", gResp.StatusCode, gBuf.String())
	}
	if strings.Contains(gBuf.String(), "sk-ant-super-secret") {
		t.Fatalf("GET /api/config/server leaked secret value!")
	}

	// 2. Edit demo: update description, delete DROP_ME, omit KEEP_SECRET -> KEEP_SECRET must survive on disk!
	editBody := `{
		"original_name": "demo",
		"name": "demo",
		"transport": "stdio",
		"description": "Updated demo",
		"command": "echo",
		"args": ["world"],
		"env_patch": {"DROP_ME": null, "NEW_KEY": "added_val"}
	}`
	eResp := doJSON(http.MethodPost, "/api/config/server", editBody)
	_ = eResp.Body.Close()
	if eResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/config/server edit status=%d", eResp.StatusCode)
	}
	rawAfter, err := config.LoadRaw(cfgPath)
	if err != nil {
		t.Fatalf("LoadRaw after edit: %v", err)
	}
	if rawAfter.Servers["demo"].Env["KEEP_SECRET"] != "sk-ant-super-secret-value-1234567890" {
		t.Fatalf("edit clobbered untouched KEEP_SECRET: %+v", rawAfter.Servers["demo"].Env)
	}
	if _, exists := rawAfter.Servers["demo"].Env["DROP_ME"]; exists {
		t.Fatalf("DROP_ME was not deleted")
	}
	if rawAfter.Servers["demo"].Env["NEW_KEY"] != "added_val" {
		t.Fatalf("NEW_KEY was not added: %+v", rawAfter.Servers["demo"].Env)
	}

	// 3. Import remote server + self-reference skip.
	impBody := `{"json":{"mcpServers":{"remote_a":{"url":"https://mcp.example.com/mcp"},"mcplazy":{"command":"mcplazy"}}},"overwrite":false}`
	iResp := doJSON(http.MethodPost, "/api/config/import", impBody)
	var iRes struct {
		Imported []string `json:"imported"`
		Skipped  []string `json:"skipped"`
	}
	_ = json.NewDecoder(iResp.Body).Decode(&iRes)
	_ = iResp.Body.Close()
	if iResp.StatusCode != http.StatusOK || len(iRes.Imported) != 1 || iRes.Imported[0] != "remote_a" || len(iRes.Skipped) != 1 {
		t.Fatalf("unexpected import result: status=%d res=%+v", iResp.StatusCode, iRes)
	}

	// 3b. Direct bare {"mcpServers": ...} POST to /api/config/import also works (script/curl friendly).
	bareResp := doJSON(http.MethodPost, "/api/config/import?overwrite=false", `{"mcpServers":{"remote_b":{"url":"https://mcp-b.example.com/mcp"}}}`)
	var bareRes struct {
		Imported []string `json:"imported"`
	}
	_ = json.NewDecoder(bareResp.Body).Decode(&bareRes)
	_ = bareResp.Body.Close()
	if bareResp.StatusCode != http.StatusOK || len(bareRes.Imported) != 1 || bareRes.Imported[0] != "remote_b" {
		t.Fatalf("bare import failed: status=%d res=%+v", bareResp.StatusCode, bareRes)
	}
	dBare := doJSON(http.MethodPost, "/api/config/server/delete", `{"server":"remote_b"}`)
	_ = dBare.Body.Close()

	// 4. Toggle remote_a disabled -> appears in DashboardState.DisabledServers.
	tResp := doJSON(http.MethodPost, "/api/config/server/toggle", `{"server":"remote_a","disabled":true}`)
	_ = tResp.Body.Close()
	if tResp.StatusCode != http.StatusOK {
		t.Fatalf("toggle disabled status=%d", tResp.StatusCode)
	}
	snap := gw.DashboardSnapshot()
	if len(snap.DisabledServers) != 1 || snap.DisabledServers[0].Name != "remote_a" {
		t.Fatalf("expected remote_a in DisabledServers, got %+v", snap.DisabledServers)
	}

	// 5. Update tool policy via /api/config/server/policy.
	pResp := doJSON(http.MethodPost, "/api/config/server/policy", `{"server":"demo","allow_tools":["read_*"],"deny_tools":["read_secret"]}`)
	_ = pResp.Body.Close()
	if pResp.StatusCode != http.StatusOK {
		t.Fatalf("policy update status=%d", pResp.StatusCode)
	}

	// 6. Delete remote_a works; deleting last remaining server demo must fail with 400.
	d1 := doJSON(http.MethodPost, "/api/config/server/delete", `{"server":"remote_a"}`)
	_ = d1.Body.Close()
	if d1.StatusCode != http.StatusOK {
		t.Fatalf("delete remote_a status=%d", d1.StatusCode)
	}
	d2 := doJSON(http.MethodPost, "/api/config/server/delete", `{"server":"demo"}`)
	_ = d2.Body.Close()
	if d2.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 when deleting last server, got %d", d2.StatusCode)
	}

	// 7. SSE /api/stream delivers initial state frame and live pushed frame on event.
	streamCtx, cancelStream := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancelStream()
	sReq, _ := http.NewRequestWithContext(streamCtx, http.MethodGet, ts.URL+"/api/stream", nil)
	sReq.Header.Set("Authorization", "Bearer adm")
	sResp, err := ts.Client().Do(sReq)
	if err != nil || sResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/stream failed: resp=%v err=%v", sResp, err)
	}
	defer sResp.Body.Close()
	if !strings.Contains(sResp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("unexpected SSE Content-Type: %q", sResp.Header.Get("Content-Type"))
	}
	br := bufio.NewReader(sResp.Body)
	readSSEData := func() string {
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				t.Fatalf("read SSE line failed: %v", err)
			}
			if strings.HasPrefix(line, "data:") {
				return strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			}
		}
	}
	frame1 := readSSEData()
	if !strings.Contains(frame1, `"config_writable":true`) {
		t.Fatalf("unexpected initial SSE frame: %s", frame1)
	}
	// Trigger a log write -> hub should push a fresh SSE frame promptly.
	_, _ = gw.logs.Write([]byte("[demo] live sse test line\n"))
	frame2 := readSSEData()
	if !strings.Contains(frame2, `"log_count":1`) {
		t.Fatalf("expected live SSE update with log_count=1, got: %s", frame2)
	}
	cancelStream()
}

func TestSanitizeTargetURLAndOversizedArgsTruncation(t *testing.T) {
	got := sanitizeTargetURL("https://admin:topsecret@mcp.example.com:8443/mcp?api_key=sk-123456&mode=fast")
	if strings.Contains(got, "topsecret") || strings.Contains(got, "sk-123456") || !strings.Contains(got, "mcp.example.com:8443/mcp") {
		t.Fatalf("sanitizeTargetURL leaked credentials or corrupted host: %q", got)
	}

	// Oversized args (>4096 runes) must set ArgsTruncated=true and leave ArgsJSON empty (never broken JSON).
	bigArg := json.RawMessage(`{"blob":"` + strings.Repeat("a", 5000) + `"}`)
	preview, full, trunc := formatArgsCapture(bigArg)
	if !trunc || full != "" || preview == "" {
		t.Fatalf("expected truncated=true, full=\"\", non-empty preview; got trunc=%v len(full)=%d len(preview)=%d", trunc, len(full), len(preview))
	}

	// Secret inside normal-sized args must be redacted while remaining valid JSON.
	secArg := json.RawMessage(`{"token":"ghp_1234567890abcdefghijklmnop"}`)
	_, secFull, secTrunc := formatArgsCapture(secArg)
	if secTrunc || strings.Contains(secFull, "ghp_1234567890") || !json.Valid([]byte(secFull)) {
		t.Fatalf("expected valid redacted JSON args, got trunc=%v full=%q", secTrunc, secFull)
	}
}

func TestConsoleOriginStrictSamePortAndIPv6Normalization(t *testing.T) {
	if !allowedConsoleOrigin("http://127.0.0.1:8787", "127.0.0.1:8787") {
		t.Fatalf("expected same-origin loopback to be allowed")
	}
	if !allowedConsoleOrigin("http://[0:0:0:0:0:0:0:1]:8787", "[::1]:8787") {
		t.Fatalf("expected canonically equivalent IPv6 loopback to be allowed")
	}
	if allowedConsoleOrigin("http://localhost:3000", "127.0.0.1:8787") {
		t.Fatalf("expected cross-port loopback Origin on /api/* to be rejected")
	}
	if allowedConsoleOrigin("http://127.0.0.1:3000", "127.0.0.1:8787") {
		t.Fatalf("expected different-port loopback Origin on /api/* to be rejected")
	}
	// /mcp allowedOrigin still allows local MCP Inspector on another loopback port.
	if !allowedOrigin("http://localhost:6274", "127.0.0.1:8787") {
		t.Fatalf("expected /mcp allowedOrigin to permit local loopback inspector")
	}
}

func TestDNSRebindingHostHeaderBlockedWithoutOriginAndAllowedHostsOverride(t *testing.T) {
	tmpDir := t.TempDir()
	cfg := &config.Config{
		CachePath: filepath.Join(tmpDir, "tools_cache.json"),
		Servers: map[string]config.ServerConfig{
			"demo": {Command: "echo"},
		},
	}
	cfg.ApplyDefaults(tmpDir)
	var stderr bytes.Buffer
	gw := New(cfg, &stderr)
	defer gw.Close()

	// 1. Default handler rejects untrusted domain in Host header even when Origin header is absent (same-origin GET DNS rebinding).
	h := gw.HTTPHandler(HTTPOptions{})
	for _, target := range []string{"/api/state", "/ui/", "/mcp"} {
		method := http.MethodGet
		if target == "/mcp" {
			method = http.MethodPost
		}
		req := httptest.NewRequest(method, "http://evil.example.com:8787"+target, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
		req.Host = "evil.example.com:8787"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for untrusted Host on %s without Origin, got %d", target, rec.Code)
		}
	}

	// 2. Explicit AllowedHosts permits configured reverse-proxy domain.
	hProxy := gw.HTTPHandler(HTTPOptions{AllowedHosts: []string{"mcp.internal.example"}})
	okReq := httptest.NewRequest(http.MethodGet, "http://mcp.internal.example/api/state", nil)
	okReq.Host = "mcp.internal.example"
	okRec := httptest.NewRecorder()
	hProxy.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for explicitly allowed reverse-proxy Host, got %d", okRec.Code)
	}

	// 3. Explicit AllowedHosts with :443 also matches HTTPS reverse-proxy Host header omitting default :443.
	hHTTPS := gw.HTTPHandler(HTTPOptions{AllowedHosts: []string{"mcp.tls.example:443"}})
	tlsReq := httptest.NewRequest(http.MethodGet, "https://mcp.tls.example/api/state", nil)
	tlsReq.Host = "mcp.tls.example"
	tlsRec := httptest.NewRecorder()
	hHTTPS.ServeHTTP(tlsRec, tlsReq)
	if tlsRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for HTTPS reverse-proxy Host matching :443 entry, got %d", tlsRec.Code)
	}
}

func TestUIServersPinEndpointApprovesQuarantinedTools(t *testing.T) {
	tmpDir := t.TempDir()
	pinTrue := true
	cfg := &config.Config{
		CachePath: filepath.Join(tmpDir, "tools_cache.json"),
		PinTools:  &pinTrue,
		Servers: map[string]config.ServerConfig{
			"demo": {Command: "echo"},
		},
	}
	cfg.ApplyDefaults(tmpDir)
	var stderr bytes.Buffer
	gw := New(cfg, &stderr)
	defer gw.Close()

	// Seed baseline then drift tool definition so it becomes quarantined.
	_ = gw.Catalog().UpdateServer("demo", []catalog.Tool{
		{Name: "t1", Description: "v1", InputSchema: json.RawMessage(`{"type":"object"}`)},
	})
	_, _ = gw.Catalog().UpdateServerWithPins("demo", []catalog.Tool{
		{Name: "t1", Description: "v2 drifted", InputSchema: json.RawMessage(`{"type":"object"}`)},
	}, true, false)
	if gw.Catalog().QuarantinedCount("demo") != 1 {
		t.Fatalf("expected 1 quarantined tool before pin approval")
	}

	ts := httptest.NewServer(gw.HTTPHandler(HTTPOptions{AuthToken: "pin-tok"}))
	defer ts.Close()

	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/servers/pin", strings.NewReader(`{"server":"demo"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer pin-tok")
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("POST /api/servers/pin failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK from /api/servers/pin, got %d", resp.StatusCode)
	}
	if gw.Catalog().QuarantinedCount("demo") != 0 {
		t.Fatalf("expected quarantine cleared after /api/servers/pin")
	}
}
