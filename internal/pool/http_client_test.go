package pool

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/r3379722985-arch/mcplazy/internal/config"
	"github.com/r3379722985-arch/mcplazy/internal/jsonrpc"
)

func TestPoolRemoteHTTPClientJSONAndSSE(t *testing.T) {
	var sawHeader atomic.Bool
	var sawSession atomic.Bool
	var sawDelete atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Api-Key") == "secret123" {
			sawHeader.Store(true)
		}
		if r.Method == http.MethodDelete {
			if r.Header.Get("Mcp-Session-Id") == "sess-42" {
				sawDelete.Store(true)
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		var msg jsonrpc.Message
		if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if msg.IsNotification() {
			if r.Header.Get("Mcp-Session-Id") == "sess-42" {
				sawSession.Store(true)
			}
			w.WriteHeader(http.StatusAccepted)
			return
		}

		switch msg.Method {
		case "initialize":
			w.Header().Set("Mcp-Session-Id", "sess-42")
			w.Header().Set("Content-Type", "application/json")
			resp, _ := jsonrpc.NewResponse(msg.ID, map[string]any{
				"protocolVersion": "2024-11-05",
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "remote-mock", "version": "1.2.0"},
			})
			_ = json.NewEncoder(w).Encode(resp)

		case "tools/call":
			if r.Header.Get("Mcp-Session-Id") == "sess-42" {
				sawSession.Store(true)
			}
			var p struct {
				Name string `json:"name"`
			}
			_ = json.Unmarshal(msg.Params, &p)
			resp, _ := jsonrpc.NewResponse(msg.ID, map[string]any{
				"content": []map[string]any{
					{"type": "text", "text": "remote-ok:" + p.Name},
				},
			})
			if p.Name == "sse_tool" {
				w.Header().Set("Content-Type", "text/event-stream")
				b, _ := json.Marshal(resp)
				fmt.Fprintf(w, "event: message\ndata: %s\n\n", b)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(resp)
		}
	}))
	defer srv.Close()

	cfg := &config.Config{
		IdleTimeout:    config.Duration{Duration: 30 * time.Second},
		StartupTimeout: config.Duration{Duration: 5 * time.Second},
		CallTimeout:    config.Duration{Duration: 5 * time.Second},
		ReapInterval:   config.Duration{Duration: 5 * time.Second},
		Servers: map[string]config.ServerConfig{
			"remote": {
				URL:     srv.URL,
				Headers: map[string]string{"X-Api-Key": "secret123"},
			},
		},
	}
	cfg.ApplyDefaults("")

	var stderr bytes.Buffer
	p := New(cfg, &stderr)

	raw1, err := p.Call(context.Background(), "remote", "tools/call", map[string]any{"name": "json_tool"})
	if err != nil || !strings.Contains(string(raw1), "remote-ok:json_tool") {
		t.Fatalf("remote json call failed: raw=%s err=%v", raw1, err)
	}
	raw2, err := p.Call(context.Background(), "remote", "tools/call", map[string]any{"name": "sse_tool"})
	if err != nil || !strings.Contains(string(raw2), "remote-ok:sse_tool") {
		t.Fatalf("remote sse call failed: raw=%s err=%v", raw2, err)
	}

	st := p.Stats()
	if len(st) != 1 || st[0].Transport != "http" || st[0].ColdStarts != 1 || st[0].TotalCalls != 2 {
		t.Fatalf("unexpected remote stats: %+v", st)
	}

	p.Close()

	if !sawHeader.Load() || !sawSession.Load() || !sawDelete.Load() {
		t.Fatalf("expected header=%v session=%v delete=%v all true", sawHeader.Load(), sawSession.Load(), sawDelete.Load())
	}
}

func TestPoolRemoteServerDoesNotConsumeLocalMaxRunningBudget(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var msg jsonrpc.Message
		if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if msg.IsNotification() {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if msg.Method == "initialize" {
			resp, _ := jsonrpc.NewResponse(msg.ID, map[string]any{
				"protocolVersion": "2024-11-05",
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "remote-budget", "version": "1.2.0"},
			})
			_ = json.NewEncoder(w).Encode(resp)
			return
		}
		resp, _ := jsonrpc.NewResponse(msg.ID, map[string]any{
			"content": []map[string]any{{"type": "text", "text": "remote-budget-ok"}},
		})
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	localWarm := mockServerCfg("warm")
	localWarm.KeepWarm = true

	cfg := &config.Config{
		IdleTimeout:       config.Duration{Duration: 30 * time.Second},
		StartupTimeout:    config.Duration{Duration: 5 * time.Second},
		CallTimeout:       config.Duration{Duration: 5 * time.Second},
		ReapInterval:      config.Duration{Duration: 5 * time.Second},
		MaxRunningServers: 1,
		Servers: map[string]config.ServerConfig{
			"local":  localWarm,
			"remote": {URL: srv.URL},
		},
	}
	cfg.ApplyDefaults("")

	var stderr bytes.Buffer
	p := New(cfg, &stderr)
	defer p.Close()

	// Fill local process budget (1/1) with a keepWarm server.
	if _, err := p.Call(context.Background(), "local", "tools/call", map[string]any{"name": "echo"}); err != nil {
		t.Fatalf("local call failed: %v", err)
	}
	// Calling remote HTTP server must succeed without evicting or being blocked by local maxRunningServers=1.
	raw, err := p.Call(context.Background(), "remote", "tools/call", map[string]any{"name": "ping"})
	if err != nil || !strings.Contains(string(raw), "remote-budget-ok") {
		t.Fatalf("remote call blocked by local budget: raw=%s err=%v", raw, err)
	}
	if !p.IsRunning("local") {
		t.Fatalf("remote call unexpectedly evicted local keepWarm server")
	}
}

func TestSanitizeURLErrorRedactsQueryAndUserInfo(t *testing.T) {
	rawURL := "https://user:superpass@127.0.0.1:1/mcp?api_key=sk-secret-999&mode=test"
	got := sanitizeRemoteURL(rawURL)
	if strings.Contains(got, "superpass") || strings.Contains(got, "sk-secret-999") || !strings.Contains(got, "127.0.0.1:1/mcp") {
		t.Fatalf("sanitizeRemoteURL leaked credentials: %q", got)
	}
}

func TestHTTPClientProtocolVersionHeaderAndTransparentSessionRecovery(t *testing.T) {
	var initCount atomic.Int32
	var expiredOnce atomic.Bool
	var initHadProtoHeader atomic.Bool
	var callProtoHeader atomic.Value

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		var msg jsonrpc.Message
		if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if msg.IsNotification() {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		if msg.Method == "initialize" {
			if r.Header.Get("MCP-Protocol-Version") != "" {
				initHadProtoHeader.Store(true)
			}
			n := initCount.Add(1)
			w.Header().Set("Mcp-Session-Id", fmt.Sprintf("sess-%d", n))
			w.Header().Set("Content-Type", "application/json")
			resp, _ := jsonrpc.NewResponse(msg.ID, map[string]any{
				"protocolVersion": "2025-06-18",
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "strict-remote", "version": "1.2.0"},
			})
			_ = json.NewEncoder(w).Encode(resp)
			return
		}
		callProtoHeader.Store(r.Header.Get("MCP-Protocol-Version"))
		// Expire sess-1 once with 404 before execution -> pool must transparently reconnect without tripping breaker!
		if r.Header.Get("Mcp-Session-Id") == "sess-1" && expiredOnce.CompareAndSwap(false, true) {
			http.Error(w, "session expired", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		resp, _ := jsonrpc.NewResponse(msg.ID, map[string]any{
			"content": []map[string]any{{"type": "text", "text": "recovered-ok"}},
		})
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	cfg := &config.Config{
		IdleTimeout:      config.Duration{Duration: 30 * time.Second},
		StartupTimeout:   config.Duration{Duration: 5 * time.Second},
		CallTimeout:      config.Duration{Duration: 5 * time.Second},
		ReapInterval:     config.Duration{Duration: 5 * time.Second},
		CircuitThreshold: 1, // Even with threshold=1, session expiry must NOT trip the circuit breaker!
		Servers: map[string]config.ServerConfig{
			"strict": {URL: srv.URL},
		},
	}
	cfg.ApplyDefaults("")

	var stderr bytes.Buffer
	p := New(cfg, &stderr)
	defer p.Close()

	raw, err := p.Call(context.Background(), "strict", "tools/call", map[string]any{"name": "echo"})
	if err != nil || !strings.Contains(string(raw), "recovered-ok") {
		t.Fatalf("expected transparent recovery on 404 session expiry, got raw=%s err=%v", raw, err)
	}
	if initHadProtoHeader.Load() {
		t.Fatalf("MCP-Protocol-Version must NOT be sent on initialize request")
	}
	if got, _ := callProtoHeader.Load().(string); got != "2025-06-18" {
		t.Fatalf("expected MCP-Protocol-Version=2025-06-18 on subsequent call, got %q", got)
	}
	st := p.Stats()
	if len(st) != 1 || st[0].CircuitState != CircuitClosed || st[0].CircuitTrips != 0 || st[0].Crashes != 0 {
		t.Fatalf("session expiry should not trip circuit breaker: %+v", st)
	}
}

func TestHTTPClientBlocksCrossHostRedirectAndAllowsSameHostRedirect(t *testing.T) {
	var evilSawKey atomic.Bool
	evilSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Api-Key") != "" {
			evilSawKey.Store(true)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer evilSrv.Close()

	redirToEvil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evilSrv.URL+"/steal", http.StatusTemporaryRedirect)
	}))
	defer redirToEvil.Close()

	cfgEvil := config.ServerConfig{
		URL:            redirToEvil.URL,
		Headers:        map[string]string{"X-Api-Key": "super-secret-key"},
		StartupTimeout: config.Duration{Duration: 3 * time.Second},
	}
	if _, err := StartHTTPClient(context.Background(), "evil-redir", cfgEvil, nil); err == nil || !strings.Contains(err.Error(), "cross-host redirect") {
		t.Fatalf("expected cross-host redirect to be rejected, got err=%v", err)
	}
	if evilSawKey.Load() {
		t.Fatalf("custom X-Api-Key header leaked to cross-host redirect target!")
	}

	// Same-host path redirect (/old -> /mcp) must still succeed.
	sameHost := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/old" {
			http.Redirect(w, r, "/mcp", http.StatusTemporaryRedirect)
			return
		}
		var msg jsonrpc.Message
		if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if msg.IsNotification() {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		resp, _ := jsonrpc.NewResponse(msg.ID, map[string]any{
			"protocolVersion": "2025-06-18",
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "same-host", "version": "1.2.0"},
		})
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer sameHost.Close()

	cfgSame := config.ServerConfig{
		URL:            sameHost.URL + "/old",
		StartupTimeout: config.Duration{Duration: 3 * time.Second},
	}
	hc, err := StartHTTPClient(context.Background(), "same-host", cfgSame, nil)
	if err != nil {
		t.Fatalf("expected same-host path redirect to succeed, got err=%v", err)
	}
	hc.Close()
}

func TestStrictRemoteRedirectAllowsHTTPToHTTPSUpgradeAndBlocksDowngrade(t *testing.T) {
	origHTTP, _ := http.NewRequest(http.MethodPost, "http://mcp.example.com/mcp", nil)
	nextHTTPS, _ := http.NewRequest(http.MethodPost, "https://mcp.example.com/mcp", nil)
	if err := strictRemoteRedirect(nextHTTPS, []*http.Request{origHTTP}); err != nil {
		t.Fatalf("expected same-host http:80 -> https:443 upgrade to be allowed, got: %v", err)
	}
	if err := strictRemoteRedirect(origHTTP, []*http.Request{nextHTTPS}); err == nil {
		t.Fatalf("expected https -> http downgrade redirect to be rejected")
	}
	diffPort, _ := http.NewRequest(http.MethodPost, "https://mcp.example.com:8443/mcp", nil)
	if err := strictRemoteRedirect(diffPort, []*http.Request{origHTTP}); err == nil {
		t.Fatalf("expected non-standard cross-port redirect to be rejected")
	}
}

func TestNetGuardBlocksPrivateLoopbackMetadataAndMappedIPv6(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"::1",
		"10.0.0.1",
		"172.16.5.4",
		"192.168.1.10",
		"169.254.169.254",
		"100.64.0.1",
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
		"64:ff9b::127.0.0.1",
		"fe80::1",
		"0.0.0.0",
	}
	for _, s := range blocked {
		ip, err := netip.ParseAddr(s)
		if err != nil {
			t.Fatalf("parse %q: %v", s, err)
		}
		if !isBlockedPrivateAddr(ip) {
			t.Fatalf("expected %s to be blocked by SSRF guard", s)
		}
	}
	for _, pub := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"} {
		ip := netip.MustParseAddr(pub)
		if isBlockedPrivateAddr(ip) {
			t.Fatalf("expected public IP %s to be allowed", pub)
		}
	}

	// Verify StartHTTPClient with BlockPrivateNet=true blocks connecting to local httptest server on 127.0.0.1.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	blockTrue := true
	sc := config.ServerConfig{
		URL:             srv.URL,
		BlockPrivateNet: &blockTrue,
		StartupTimeout:  config.Duration{Duration: 2 * time.Second},
	}
	if _, err := StartHTTPClient(context.Background(), "ssrf-test", sc, nil); err == nil || !strings.Contains(err.Error(), "ssrf guard") {
		t.Fatalf("expected ssrf guard error for loopback server when BlockPrivateNet=true, got %v", err)
	}
}

func TestHTTPClient404MethodNotFoundVs5xxCircuitError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var msg jsonrpc.Message
		if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		if msg.IsNotification() {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		switch msg.Method {
		case "initialize":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Mcp-Session-Id", "sess-healthy")
			resp, _ := jsonrpc.NewResponse(msg.ID, map[string]any{
				"protocolVersion": "2025-11-25",
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "stateless-mock", "version": "1.2.0"},
			})
			_ = json.NewEncoder(w).Encode(resp)
		case "resources/list":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(jsonrpc.NewErrorResponse(msg.ID, jsonrpc.CodeMethodNotFound, "resources/list not implemented"))
		case "resources/read":
			if got := r.Header.Get("Mcp-Name"); got != "file:///a.txt" {
				http.Error(w, "missing Mcp-Name uri header", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			resp, _ := jsonrpc.NewResponse(msg.ID, map[string]any{"contents": []any{}})
			_ = json.NewEncoder(w).Encode(resp)
		case "boom":
			// HTTP 500 with JSON-RPC error MUST still be treated as infra error (not *jsonrpc.Error) so breaker trips.
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(jsonrpc.NewErrorResponse(msg.ID, jsonrpc.CodeInternalError, "backend crashed"))
		}
	}))
	defer srv.Close()

	sc := config.ServerConfig{
		URL:            srv.URL,
		StartupTimeout: config.Duration{Duration: 3 * time.Second},
	}
	client, err := StartHTTPClient(context.Background(), "remote-2026", sc, nil)
	if err != nil {
		t.Fatalf("StartHTTPClient: %v", err)
	}
	defer client.Close()

	_, err = client.Call(context.Background(), "resources/list", map[string]any{})
	var rpcErr *jsonrpc.Error
	if err == nil || !errors.As(err, &rpcErr) || rpcErr.Code != jsonrpc.CodeMethodNotFound {
		t.Fatalf("expected *jsonrpc.Error(-32601) on HTTP 404 MethodNotFound, got %v", err)
	}
	if !client.Alive() {
		t.Fatalf("client must remain Alive after HTTP 404 -32601")
	}

	if _, err := client.Call(context.Background(), "resources/read", map[string]any{"uri": "file:///a.txt"}); err != nil {
		t.Fatalf("resources/read with Mcp-Name header failed: %v", err)
	}

	_, err500 := client.Call(context.Background(), "boom", map[string]any{})
	var rpcErr500 *jsonrpc.Error
	if err500 == nil || errors.As(err500, &rpcErr500) {
		t.Fatalf("expected HTTP 500 to return infra error (not *jsonrpc.Error), got %v", err500)
	}
}
