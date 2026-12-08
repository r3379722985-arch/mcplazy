package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/r3379722985-arch/mcplazy/internal/catalog"
	"github.com/r3379722985-arch/mcplazy/internal/config"
	"github.com/r3379722985-arch/mcplazy/internal/guard"
)

func TestV100ApprovalGateAllowEditDenyAndTimeout(t *testing.T) {
	tmpDir := t.TempDir()
	cfg := &config.Config{
		CachePath:       filepath.Join(tmpDir, "tools_cache.json"),
		ApprovalTimeout: config.Duration{Duration: 2 * time.Second},
		Servers: map[string]config.ServerConfig{
			"demo": {
				Command:  os.Args[0],
				Args:     []string{"-test.run=TestHelperProcess", "--"},
				Env:      map[string]string{"GO_WANT_GW_MOCK": "1"},
				AskTools: []string{"ping_*"},
			},
		},
	}
	cfg.ApplyDefaults(tmpDir)
	var stderr bytes.Buffer
	gw := New(cfg, &stderr)
	defer gw.Close()

	// 1. Operator approves parked call via DecideApproval (with edited args).
	done1 := make(chan InvokeOutcome, 1)
	go func() {
		done1 <- gw.InvokeTool(context.Background(), "demo", "ping_tool", json.RawMessage(`{"k":"orig"}`))
	}()

	var pending []PendingApproval
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		pending = gw.PendingApprovals()
		if len(pending) == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(pending) != 1 || pending[0].Tool != "ping_tool" {
		t.Fatalf("expected 1 pending approval for ping_tool, got %+v", pending)
	}
	if err := gw.DecideApproval(pending[0].ID, true, "", json.RawMessage(`{"k":"edited"}`)); err != nil {
		t.Fatalf("DecideApproval allow: %v", err)
	}
	out1 := <-done1
	if !out1.OK || !strings.Contains(string(out1.Result), "pong") {
		t.Fatalf("expected approved call to succeed, got %+v", out1)
	}

	// 2. Operator denies parked call via HTTP POST /api/approvals/decide.
	ts := httptest.NewServer(gw.HTTPHandler(HTTPOptions{AuthToken: "hitl-tok"}))
	defer ts.Close()

	done2 := make(chan InvokeOutcome, 1)
	go func() {
		done2 <- gw.InvokeTool(context.Background(), "demo", "ping_tool", json.RawMessage(`{}`))
	}()
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		pending = gw.PendingApprovals()
		if len(pending) == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(pending) != 1 {
		t.Fatalf("expected 1 pending approval before deny, got %+v", pending)
	}
	reqBody, _ := json.Marshal(map[string]any{"id": pending[0].ID, "decision": "deny", "reason": "not now"})
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/approvals/decide", bytes.NewReader(reqBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer hitl-tok")
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("POST /api/approvals/decide: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK from /api/approvals/decide, got %d", resp.StatusCode)
	}
	out2 := <-done2
	if out2.OK || out2.Status != "approval_denied" || !strings.Contains(out2.Error, "not now") {
		t.Fatalf("expected approval_denied with reason, got %+v", out2)
	}

	// 3. Context cancellation cleanly withdraws pending approval.
	cancelCtx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	out3 := gw.InvokeTool(cancelCtx, "demo", "ping_tool", json.RawMessage(`{}`))
	if out3.OK || out3.Status != "cancelled" {
		t.Fatalf("expected cancelled status on ctx timeout, got %+v", out3)
	}
	if len(gw.PendingApprovals()) != 0 {
		t.Fatalf("expected 0 leaked pending approvals after cancel, got %+v", gw.PendingApprovals())
	}
}

func TestV100SingleFlightCacheAndWriteBarrier(t *testing.T) {
	tmpDir := t.TempDir()
	cfg := &config.Config{
		CachePath: filepath.Join(tmpDir, "tools_cache.json"),
		CacheTTL:  config.Duration{Duration: 30 * time.Second},
		Servers: map[string]config.ServerConfig{
			"demo": {
				Command:    os.Args[0],
				Args:       []string{"-test.run=TestHelperProcess", "--"},
				Env:        map[string]string{"GO_WANT_GW_MOCK": "1"},
				CacheTools: []string{"ping_*"},
			},
		},
	}
	cfg.ApplyDefaults(tmpDir)
	var stderr bytes.Buffer
	gw := New(cfg, &stderr)
	defer gw.Close()

	// 1. Fire 6 concurrent identical calls -> Single-Flight coalesces so downstream executes only ONCE.
	var wg sync.WaitGroup
	outcomes := make([]InvokeOutcome, 6)
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			// Mix key order to verify canonical JSON cache key equivalence.
			arg := `{"a":1,"b":2}`
			if idx%2 == 1 {
				arg = `{"b":2,"a":1}`
			}
			outcomes[idx] = gw.InvokeTool(context.Background(), "demo", "ping_tool", json.RawMessage(arg))
		}(i)
	}
	wg.Wait()
	for i, o := range outcomes {
		if !o.OK {
			t.Fatalf("concurrent cached call %d failed: %+v", i, o)
		}
	}
	stats1 := gw.Pool().Stats()
	if len(stats1) != 1 || stats1[0].TotalCalls != 1 {
		t.Fatalf("expected exactly 1 downstream pool call under Single-Flight, got %+v", stats1)
	}

	// 2. Subsequent identical call hits TTL cache (still 1 downstream call total).
	hitOut := gw.InvokeTool(context.Background(), "demo", "ping_tool", json.RawMessage(`{"a":1,"b":2}`))
	if !hitOut.OK || !hitOut.Cached {
		t.Fatalf("expected cache hit with Cached=true, got %+v", hitOut)
	}
	if gw.Pool().Stats()[0].TotalCalls != 1 {
		t.Fatalf("expected downstream calls to stay at 1 after cache hit, got %d", gw.Pool().Stats()[0].TotalCalls)
	}

	// 3. Write-barrier: invoking non-cached tool invalidates server cache.
	writeOut := gw.InvokeTool(context.Background(), "demo", "delete_all", json.RawMessage(`{}`))
	if !writeOut.OK {
		t.Fatalf("write call failed: %+v", writeOut)
	}
	afterWrite := gw.InvokeTool(context.Background(), "demo", "ping_tool", json.RawMessage(`{"a":1,"b":2}`))
	if !afterWrite.OK || afterWrite.Cached {
		t.Fatalf("expected cache miss after write barrier, got %+v", afterWrite)
	}
	if gw.Pool().Stats()[0].TotalCalls != 3 {
		t.Fatalf("expected 3 total downstream calls (1 read + 1 write + 1 post-barrier read), got %d", gw.Pool().Stats()[0].TotalCalls)
	}
	cStats := gw.CacheStats()
	if cStats.Hits < 1 || cStats.Invalidations < 1 {
		t.Fatalf("expected cache hits & invalidations recorded, got %+v", cStats)
	}
}

func TestV100VirtualProfileScopingHTTPAndAuditAndTypes(t *testing.T) {
	tmpDir := t.TempDir()
	auditPath := filepath.Join(tmpDir, "audit.jsonl")
	cfg := &config.Config{
		CachePath:    filepath.Join(tmpDir, "tools_cache.json"),
		AuditLogPath: auditPath,
		Profiles: map[string]config.ProfileConfig{
			"readonly": {
				Description: "Read-only profile",
				Servers:     []string{"demo"},
				AllowTools:  []string{"ping_*"},
			},
		},
		Servers: map[string]config.ServerConfig{
			"demo": {
				Command: os.Args[0],
				Args:    []string{"-test.run=TestHelperProcess", "--"},
				Env:     map[string]string{"GO_WANT_GW_MOCK": "1"},
			},
			"hidden": {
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

	_ = gw.Catalog().UpdateServer("demo", []catalog.Tool{
		{Name: "ping_tool", Description: "Read ping", InputSchema: json.RawMessage(`{"type":"object","properties":{"q":{"type":"string"}}}`)},
		{Name: "delete_all", Description: "Destructive op", InputSchema: json.RawMessage(`{"type":"object"}`)},
	})
	_ = gw.Catalog().UpdateServer("hidden", []catalog.Tool{
		{Name: "secret_op", Description: "Hidden op", InputSchema: json.RawMessage(`{"type":"object"}`)},
	})

	ts := httptest.NewServer(gw.HTTPHandler(HTTPOptions{AuthToken: "v1-tok"}))
	defer ts.Close()

	postMCP := func(path, payload string) (int, string) {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+path, strings.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer v1-tok")
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	// 1. Unknown profile returns 404.
	st404, _ := postMCP("/mcp/nonexistent", `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	if st404 != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown profile, got %d", st404)
	}

	// 2. /mcp/readonly list_servers hides "hidden" server.
	stList, bodyList := postMCP("/mcp/readonly", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_servers","arguments":{}}}`)
	if stList != http.StatusOK || !strings.Contains(bodyList, "demo") || strings.Contains(bodyList, "hidden") {
		t.Fatalf("expected readonly profile to expose only demo, got %d %s", stList, bodyList)
	}

	// 3. /mcp/readonly blocks delete_all (not in profile allowTools) and allows ping_tool.
	_, bodyDeny := postMCP("/mcp/readonly", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"invoke_tool","arguments":{"server":"demo","tool":"delete_all","arguments":{}}}}`)
	if !strings.Contains(bodyDeny, "blocked by policy") {
		t.Fatalf("expected delete_all blocked in readonly profile, got %s", bodyDeny)
	}
	_, bodyAllow := postMCP("/mcp/readonly", `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"invoke_tool","arguments":{"server":"demo","tool":"ping_tool","arguments":{}}}}`)
	if !strings.Contains(bodyAllow, "pong") {
		t.Fatalf("expected ping_tool allowed in readonly profile, got %s", bodyAllow)
	}

	// 3b. Unauthenticated request to /mcp/nonexistent must return 401 (no profile enumeration before auth).
	noAuthReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp/nonexistent", strings.NewReader(`{"jsonrpc":"2.0","id":9,"method":"ping"}`))
	noAuthResp, err := ts.Client().Do(noAuthReq)
	if err != nil {
		t.Fatalf("unauth /mcp/nonexistent: %v", err)
	}
	_ = noAuthResp.Body.Close()
	if noAuthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 before profile existence check, got %d", noAuthResp.StatusCode)
	}

	// 3c. Profile isolation on stop_server, reload_config, and gateway_stats.
	_, bodyStopHidden := postMCP("/mcp/readonly", `{"jsonrpc":"2.0","id":31,"method":"tools/call","params":{"name":"stop_server","arguments":{"server":"hidden"}}}`)
	if !strings.Contains(bodyStopHidden, "not permitted in profile") {
		t.Fatalf("expected stop_server on hidden server blocked in readonly profile, got %s", bodyStopHidden)
	}
	_, bodyReload := postMCP("/mcp/readonly", `{"jsonrpc":"2.0","id":32,"method":"tools/call","params":{"name":"reload_config","arguments":{}}}`)
	if !strings.Contains(bodyReload, "not permitted on scoped profile") {
		t.Fatalf("expected reload_config blocked in readonly profile, got %s", bodyReload)
	}
	_, bodyStats := postMCP("/mcp/readonly", `{"jsonrpc":"2.0","id":33,"method":"tools/call","params":{"name":"gateway_stats","arguments":{}}}`)
	var statsRPC struct {
		Result json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal([]byte(bodyStats), &statsRPC); err != nil {
		t.Fatalf("unmarshal gateway_stats RPC: %v (%s)", err, bodyStats)
	}
	statsInner := extractBody(statsRPC.Result)
	if strings.Contains(statsInner, `"hidden"`) || !strings.Contains(statsInner, `"demo"`) {
		t.Fatalf("expected gateway_stats in readonly profile to hide hidden server, got %s", statsInner)
	}
	// Verify list_servers cached_tools count under readonly profile counts only profile-allowed tools (1, not 2).
	var listRPC struct {
		Result json.RawMessage `json:"result"`
	}
	_ = json.Unmarshal([]byte(bodyList), &listRPC)
	if !strings.Contains(extractBody(listRPC.Result), `"cached_tools":1`) {
		t.Fatalf("expected readonly list_servers cached_tools=1, got %s", extractBody(listRPC.Result))
	}

	// 3d. Session created on /mcp/readonly must NOT be accepted on default /mcp.
	initReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp/readonly", strings.NewReader(`{"jsonrpc":"2.0","id":34,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}`))
	initReq.Header.Set("Content-Type", "application/json")
	initReq.Header.Set("Authorization", "Bearer v1-tok")
	initResp, err := ts.Client().Do(initReq)
	if err != nil {
		t.Fatalf("init /mcp/readonly: %v", err)
	}
	profSID := initResp.Header.Get("Mcp-Session-Id")
	_ = initResp.Body.Close()
	if profSID == "" {
		t.Fatalf("expected Mcp-Session-Id from /mcp/readonly initialize")
	}
	crossReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":35,"method":"ping"}`))
	crossReq.Header.Set("Content-Type", "application/json")
	crossReq.Header.Set("Authorization", "Bearer v1-tok")
	crossReq.Header.Set("Mcp-Session-Id", profSID)
	crossResp, err := ts.Client().Do(crossReq)
	if err != nil {
		t.Fatalf("cross-profile session check: %v", err)
	}
	_ = crossResp.Body.Close()
	if crossResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 when reusing profile session on /mcp, got %d", crossResp.StatusCode)
	}

	// 4. GET /api/tools/types?profile=readonly exports only ping_tool .d.ts!
	tReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/tools/types?profile=readonly", nil)
	tReq.Header.Set("Authorization", "Bearer v1-tok")
	tResp, err := ts.Client().Do(tReq)
	if err != nil {
		t.Fatalf("GET /api/tools/types: %v", err)
	}
	tBody, _ := io.ReadAll(tResp.Body)
	_ = tResp.Body.Close()
	if tResp.StatusCode != http.StatusOK || !strings.Contains(string(tBody), "ping_tool") || strings.Contains(string(tBody), "delete_all") || strings.Contains(string(tBody), "secret_op") {
		t.Fatalf("unexpected profile .d.ts export (%d): %s", tResp.StatusCode, string(tBody))
	}

	// 5. Tamper-evident audit log persisted & verifies cleanly.
	vRep, err := guard.VerifyAuditLog(auditPath)
	if err != nil || !vRep.Valid || vRep.Entries < 2 {
		t.Fatalf("expected valid hash-chained audit log with >=2 entries, got rep=%+v err=%v", vRep, err)
	}

	// 6. Offline security posture audit reports findings cleanly (including unknown server in profile).
	cfg.Profiles["broken"] = config.ProfileConfig{Servers: []string{"nonexistent_srv"}}
	aRep := RunSecurityAudit(cfg, gw.Catalog())
	if aRep.ServersChecked != 2 || aRep.ToolsChecked != 3 || aRep.MediumCount == 0 {
		t.Fatalf("unexpected RunSecurityAudit report: %+v", aRep)
	}
	sawProfWarn := false
	for _, f := range aRep.Findings {
		if f.Code == "profile_unknown_server" && f.Server == "nonexistent_srv" {
			sawProfWarn = true
			break
		}
	}
	if !sawProfWarn {
		t.Fatalf("expected profile_unknown_server finding, got %+v", aRep.Findings)
	}
}

func TestV100MCP2026DualEraDiscoverHeadersAndPathJail(t *testing.T) {
	tmpDir := t.TempDir()
	workDir := filepath.Join(tmpDir, "work")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatalf("mkdir work: %v", err)
	}
	cfg := &config.Config{
		CachePath: filepath.Join(tmpDir, "tools_cache.json"),
		Servers: map[string]config.ServerConfig{
			"fs": {
				Command:      os.Args[0],
				Args:         []string{"-test.run=TestHelperProcess", "--"},
				Env:          map[string]string{"GO_WANT_GW_MOCK": "1"},
				Dir:          workDir,
				AllowedPaths: []string{workDir},
			},
		},
	}
	cfg.ApplyDefaults(tmpDir)
	var stderr bytes.Buffer
	gw := New(cfg, &stderr)
	defer gw.Close()

	ts := httptest.NewServer(gw.HTTPHandler(HTTPOptions{}))
	defer ts.Close()

	// 1. server/discover with MCP-Protocol-Version: 2026-07-28 and matching Mcp-Method header.
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{}}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("MCP-Protocol-Version", "2026-07-28")
	req.Header.Set("Mcp-Method", "server/discover")
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("server/discover: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"2026-07-28"`) || !strings.Contains(string(body), `"supportedVersions"`) {
		t.Fatalf("unexpected server/discover response (%d): %s", resp.StatusCode, string(body))
	}

	// 2. Unsupported MCP-Protocol-Version returns 400 + -32022 with data.supported.
	badPV, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"ping"}`))
	badPV.Header.Set("Content-Type", "application/json")
	badPV.Header.Set("MCP-Protocol-Version", "2099-01-01")
	resp2, err := ts.Client().Do(badPV)
	if err != nil {
		t.Fatalf("bad protocol version: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusBadRequest || !strings.Contains(string(body2), `-32022`) || !strings.Contains(string(body2), `"supported"`) {
		t.Fatalf("expected 400 + -32022 with supported versions, got (%d): %s", resp2.StatusCode, string(body2))
	}

	// 3. Mismatched Mcp-Method header returns 400 + -32020 HeaderMismatch.
	badHdr, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`))
	badHdr.Header.Set("Content-Type", "application/json")
	badHdr.Header.Set("Mcp-Method", "tools/call")
	resp3, err := ts.Client().Do(badHdr)
	if err != nil {
		t.Fatalf("bad Mcp-Method header: %v", err)
	}
	body3, _ := io.ReadAll(resp3.Body)
	_ = resp3.Body.Close()
	if resp3.StatusCode != http.StatusBadRequest || !strings.Contains(string(body3), `-32020`) {
		t.Fatalf("expected 400 + -32020 HeaderMismatch, got (%d): %s", resp3.StatusCode, string(body3))
	}

	// 4. Path-jail blocks traversal BEFORE waking downstream server (0 cold starts!).
	out := gw.InvokeTool(context.Background(), "fs", "read_file", json.RawMessage(`{"path":"../../etc/passwd"}`))
	if out.OK || out.Status != "path_blocked" {
		t.Fatalf("expected path_blocked for ../ traversal, got %+v", out)
	}
	if gw.DashboardSnapshot().Guard.PathBlocks != 1 {
		t.Fatalf("expected Guard.PathBlocks=1, got %+v", gw.DashboardSnapshot().Guard)
	}
}

func TestV110MirrorHeaderSmugglingDynamicNegotiationResourcesPromptsRateLimitAndMetrics(t *testing.T) {
	tmpDir := t.TempDir()
	cfg := &config.Config{
		CachePath: filepath.Join(tmpDir, "tools_cache.json"),
		Servers: map[string]config.ServerConfig{
			"demo": {
				Command:         os.Args[0],
				Args:            []string{"-test.run=TestHelperProcess", "--"},
				Env:             map[string]string{"GO_WANT_GW_MOCK": "1"},
				RateLimitPerMin: 1,
				RateLimitBurst:  2,
			},
		},
	}
	cfg.ApplyDefaults(tmpDir)
	var stderr bytes.Buffer
	gw := New(cfg, &stderr)
	defer gw.Close()

	// Seed cached resources, templates, and prompts.
	_ = gw.Catalog().UpdateServer("demo", []catalog.Tool{
		{Name: "ping_tool", Description: "Ping", InputSchema: json.RawMessage(`{"type":"object"}`)},
	})
	_ = gw.Catalog().UpdateServerExtras(
		"demo",
		[]catalog.Resource{{URI: "file:///notes/readme.md", Name: "readme", MimeType: "text/markdown"}},
		[]catalog.ResourceTemplate{{URITemplate: "file:///notes/{name}", Name: "note_tpl"}},
		[]catalog.Prompt{{Name: "summarize", Description: "Summarize text"}},
	)

	ts := httptest.NewServer(gw.HTTPHandler(HTTPOptions{AuthToken: "v11-tok"}))
	defer ts.Close()

	// 1. Dynamic protocolVersion negotiation: 2025-11-25 echoed back, capabilities advertises resources & prompts.
	initReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`))
	initReq.Header.Set("Content-Type", "application/json")
	initReq.Header.Set("Authorization", "Bearer v11-tok")
	initResp, err := ts.Client().Do(initReq)
	if err != nil {
		t.Fatalf("initialize: %v", err)
	}
	initBody, _ := io.ReadAll(initResp.Body)
	_ = initResp.Body.Close()
	if initResp.StatusCode != http.StatusOK || !strings.Contains(string(initBody), `"2025-11-25"`) || !strings.Contains(string(initBody), `"resources"`) || !strings.Contains(string(initBody), `"prompts"`) {
		t.Fatalf("expected negotiated 2025-11-25 with resources & prompts capabilities, got %d %s", initResp.StatusCode, string(initBody))
	}

	// 2. Duplicate Mcp-Method header smuggling rejected with 400 + -32020.
	dupReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"ping"}`))
	dupReq.Header.Set("Content-Type", "application/json")
	dupReq.Header.Set("Authorization", "Bearer v11-tok")
	dupReq.Header.Add("Mcp-Method", "ping")
	dupReq.Header.Add("Mcp-Method", "tools/call")
	dupResp, err := ts.Client().Do(dupReq)
	if err != nil {
		t.Fatalf("dup Mcp-Method: %v", err)
	}
	dupBody, _ := io.ReadAll(dupResp.Body)
	_ = dupResp.Body.Close()
	if dupResp.StatusCode != http.StatusBadRequest || !strings.Contains(string(dupBody), `-32020`) {
		t.Fatalf("expected 400 + -32020 for duplicate Mcp-Method, got %d %s", dupResp.StatusCode, string(dupBody))
	}

	// 3. Mcp-Name mismatch on tools/call rejected with 400 + -32020.
	badNameReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_servers","arguments":{}}}`))
	badNameReq.Header.Set("Content-Type", "application/json")
	badNameReq.Header.Set("Authorization", "Bearer v11-tok")
	badNameReq.Header.Set("Mcp-Method", "tools/call")
	badNameReq.Header.Set("Mcp-Name", "invoke_tool")
	badNameResp, err := ts.Client().Do(badNameReq)
	if err != nil {
		t.Fatalf("bad Mcp-Name: %v", err)
	}
	badNameBody, _ := io.ReadAll(badNameResp.Body)
	_ = badNameResp.Body.Close()
	if badNameResp.StatusCode != http.StatusBadRequest || !strings.Contains(string(badNameBody), `-32020`) {
		t.Fatalf("expected 400 + -32020 for Mcp-Name mismatch, got %d %s", badNameResp.StatusCode, string(badNameBody))
	}

	// 3b. Mcp-Name mismatch on resources/read & MCP-Protocol-Version vs params._meta mismatch rejected with 400 + -32020.
	badResHdr, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":31,"method":"resources/read","params":{"uri":"mcplazy://demo/file:///notes/readme.md"}}`))
	badResHdr.Header.Set("Content-Type", "application/json")
	badResHdr.Header.Set("Authorization", "Bearer v11-tok")
	badResHdr.Header.Set("Mcp-Method", "resources/read")
	badResHdr.Header.Set("Mcp-Name", "mcplazy://demo/file:///other.md")
	badResResp, err := ts.Client().Do(badResHdr)
	if err != nil {
		t.Fatalf("bad resources/read Mcp-Name: %v", err)
	}
	badResBody, _ := io.ReadAll(badResResp.Body)
	_ = badResResp.Body.Close()
	if badResResp.StatusCode != http.StatusBadRequest || !strings.Contains(string(badResBody), `-32020`) {
		t.Fatalf("expected 400 + -32020 for resources/read Mcp-Name mismatch, got %d %s", badResResp.StatusCode, string(badResBody))
	}

	badMetaPV, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":32,"method":"ping","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2025-11-25"}}}`))
	badMetaPV.Header.Set("Content-Type", "application/json")
	badMetaPV.Header.Set("Authorization", "Bearer v11-tok")
	badMetaPV.Header.Set("MCP-Protocol-Version", "2026-07-28")
	badMetaResp, err := ts.Client().Do(badMetaPV)
	if err != nil {
		t.Fatalf("bad _meta protocolVersion: %v", err)
	}
	badMetaBody, _ := io.ReadAll(badMetaResp.Body)
	_ = badMetaResp.Body.Close()
	if badMetaResp.StatusCode != http.StatusBadRequest || !strings.Contains(string(badMetaBody), `-32020`) {
		t.Fatalf("expected 400 + -32020 for header/_meta protocolVersion mismatch, got %d %s", badMetaResp.StatusCode, string(badMetaBody))
	}

	// 4. Lazy resources/list, resources/templates/list, prompts/list return namespaced cached items at 0 cold starts!
	for _, tc := range []struct {
		method string
		want   string
	}{
		{"resources/list", `"mcplazy://demo/file:///notes/readme.md"`},
		{"resources/templates/list", `"mcplazy://demo/file:///notes/{name}"`},
		{"prompts/list", `"demo/summarize"`},
	} {
		r, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":10,"method":"`+tc.method+`","params":{}}`))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer v11-tok")
		resp, err := ts.Client().Do(r)
		if err != nil {
			t.Fatalf("%s: %v", tc.method, err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(b), tc.want) {
			t.Fatalf("%s expected %s, got %d %s", tc.method, tc.want, resp.StatusCode, string(b))
		}
	}
	if gw.Pool().Stats()[0].ColdStarts != 0 {
		t.Fatalf("expected 0 cold starts after lazy resources/prompts list, got %d", gw.Pool().Stats()[0].ColdStarts)
	}

	// 5. Per-server token bucket rate limiter (burst=2): first 2 pass, 3rd is rate_limited!
	o1 := gw.InvokeTool(context.Background(), "demo", "ping_tool", json.RawMessage(`{"n":1}`))
	o2 := gw.InvokeTool(context.Background(), "demo", "ping_tool", json.RawMessage(`{"n":2}`))
	o3 := gw.InvokeTool(context.Background(), "demo", "ping_tool", json.RawMessage(`{"n":3}`))
	if !o1.OK || !o2.OK || o3.OK || o3.Status != "rate_limited" {
		t.Fatalf("expected burst=2 to allow 2 calls and rate-limit 3rd, got o1=%+v o2=%+v o3=%+v", o1, o2, o3)
	}

	// 6. GET /metrics exports Prometheus 0.0.4 text metrics (auth enforced).
	unauthM, _ := ts.Client().Get(ts.URL + "/metrics")
	_ = unauthM.Body.Close()
	if unauthM.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated /metrics, got %d", unauthM.StatusCode)
	}
	mReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/metrics", nil)
	mReq.Header.Set("Authorization", "Bearer v11-tok")
	mResp, err := ts.Client().Do(mReq)
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	mBody, _ := io.ReadAll(mResp.Body)
	_ = mResp.Body.Close()
	for _, want := range []string{
		"mcplazy_up 1",
		`mcplazy_guard_blocks_total{reason="rate_limit"} 1`,
		`mcplazy_server_calls_total{server="demo"}`,
	} {
		if mResp.StatusCode != http.StatusOK || !strings.Contains(string(mBody), want) {
			t.Fatalf("expected %q in /metrics (%d):\n%s", want, mResp.StatusCode, string(mBody))
		}
	}
}

func TestV120CapabilityGatedSyncSkipsUnsupportedExtrasAndDiscoversAdvertisedOnes(t *testing.T) {
	var toolOnlyExtrasHit atomic.Int32
	toolOnlySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var msg struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&msg)
		if len(bytes.TrimSpace(msg.ID)) == 0 {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch msg.Method {
		case "initialize":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": msg.ID,
				"result": map[string]any{
					"protocolVersion": "2025-11-25",
					"capabilities":    map[string]any{"tools": map[string]any{}},
					"serverInfo":      map[string]any{"name": "tool-only", "version": "1.2.0"},
				},
			})
		case "tools/list":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": msg.ID,
				"result": map[string]any{
					"tools": []map[string]any{{"name": "t1", "description": "tool 1", "inputSchema": map[string]any{"type": "object"}}},
				},
			})
		default:
			toolOnlyExtrasHit.Add(1)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer toolOnlySrv.Close()

	fullCapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var msg struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&msg)
		if len(bytes.TrimSpace(msg.ID)) == 0 {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch msg.Method {
		case "initialize":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": msg.ID,
				"result": map[string]any{
					"protocolVersion": "2025-11-25",
					"capabilities": map[string]any{
						"tools":     map[string]any{},
						"resources": map[string]any{},
						"prompts":   map[string]any{},
					},
					"serverInfo": map[string]any{"name": "full-cap", "version": "1.2.0"},
				},
			})
		case "tools/list":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": msg.ID,
				"result": map[string]any{"tools": []map[string]any{{"name": "t2", "inputSchema": map[string]any{"type": "object"}}}},
			})
		case "resources/list":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": msg.ID,
				"result": map[string]any{"resources": []map[string]any{{"uri": "file:///doc.md", "name": "doc"}}},
			})
		case "resources/templates/list":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": msg.ID,
				"result": map[string]any{"resourceTemplates": []map[string]any{}},
			})
		case "prompts/list":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": msg.ID,
				"result": map[string]any{"prompts": []map[string]any{{"name": "review"}}},
			})
		}
	}))
	defer fullCapSrv.Close()

	tmpDir := t.TempDir()
	cfg := &config.Config{
		CachePath: filepath.Join(tmpDir, "tools_cache.json"),
		Servers: map[string]config.ServerConfig{
			"toolonly": {URL: toolOnlySrv.URL},
			"fullcap":  {URL: fullCapSrv.URL},
		},
	}
	cfg.ApplyDefaults(tmpDir)
	var stderr bytes.Buffer
	gw := New(cfg, &stderr)
	defer gw.Close()

	if _, err := gw.SyncServer(context.Background(), "toolonly"); err != nil {
		t.Fatalf("SyncServer(toolonly): %v", err)
	}
	if got := toolOnlyExtrasHit.Load(); got != 0 {
		t.Fatalf("expected 0 extra RPC calls to tool-only server, got %d", got)
	}

	if _, err := gw.SyncServer(context.Background(), "fullcap"); err != nil {
		t.Fatalf("SyncServer(fullcap): %v", err)
	}
	if gw.Catalog().ResourceCount("fullcap") != 1 || gw.Catalog().PromptCount("fullcap") != 1 {
		t.Fatalf("expected advertised resources & prompts to be cached, got res=%d pr=%d", gw.Catalog().ResourceCount("fullcap"), gw.Catalog().PromptCount("fullcap"))
	}
}
