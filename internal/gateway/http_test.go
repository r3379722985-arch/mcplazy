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
	"sync/atomic"
	"testing"
	"time"

	"github.com/r3379722985-arch/mcplazy/internal/config"
	"github.com/r3379722985-arch/mcplazy/internal/jsonrpc"
)

func TestDaemonHTTPAndMultiClientStdioBridgeSharePool(t *testing.T) {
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

	daemon := httptest.NewServer(gw.HTTPHandler(HTTPOptions{AuthToken: "s3cr3t"}))
	defer daemon.Close()

	// 1. /healthz works without auth.
	hResp, err := http.Get(daemon.URL + "/healthz")
	if err != nil || hResp.StatusCode != http.StatusOK {
		t.Fatalf("healthz failed: resp=%v err=%v", hResp, err)
	}
	_ = hResp.Body.Close()

	// 2. Unauthorized POST to /mcp must be rejected with 401.
	uResp, err := http.Post(daemon.URL+"/mcp", "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	if err != nil || uResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth token, got resp=%v err=%v", uResp, err)
	}
	_ = uResp.Body.Close()

	// 2a. Cross-origin browser request from non-loopback Origin must return 403.
	origReq, _ := http.NewRequest(http.MethodPost, daemon.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	origReq.Header.Set("Content-Type", "application/json")
	origReq.Header.Set("Origin", "https://evil.example.com")
	origResp, err := daemon.Client().Do(origReq)
	if err != nil || origResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for untrusted Origin, got resp=%v err=%v", origResp, err)
	}
	_ = origResp.Body.Close()

	// 2b. Unknown/expired Mcp-Session-Id must return 404.
	badReq, _ := http.NewRequest(http.MethodPost, daemon.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	badReq.Header.Set("Content-Type", "application/json")
	badReq.Header.Set("Authorization", "Bearer s3cr3t")
	badReq.Header.Set("Mcp-Session-Id", "nonexistent-session")
	badResp, err := daemon.Client().Do(badReq)
	if err != nil || badResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown session id, got resp=%v err=%v", badResp, err)
	}
	_ = badResp.Body.Close()

	// 3. Run two independent stdio-bridge clients against the same daemon -> must share 1 downstream cold start!
	runBridgeClient := func(clientName string) {
		inR, inW := io.Pipe()
		outR, outW := io.Pipe()
		done := make(chan error, 1)
		go func() {
			err := ServeBridge(context.Background(), inR, outW, BridgeOptions{
				Endpoint:  daemon.URL,
				AuthToken: "s3cr3t",
				Client:    daemon.Client(),
			})
			_ = outW.Close()
			done <- err
		}()

		respReader := jsonrpc.NewReader(outR)
		calls := []struct {
			req    string
			expect string
		}{
			{`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}`, `"mcplazy"`},
			{`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"invoke_tool","arguments":{"server":"demo","tool":"ping_tool","arguments":{}}}}`, `pong`},
		}
		for _, tc := range calls {
			if _, err := io.WriteString(inW, tc.req+"\n"); err != nil {
				t.Fatalf("%s write: %v", clientName, err)
			}
			resp, err := respReader.ReadMessage()
			if err != nil {
				t.Fatalf("%s read: %v", clientName, err)
			}
			if !strings.Contains(extractBody(resp.Result), tc.expect) {
				t.Fatalf("%s expected %q, got: %s", clientName, tc.expect, resp.Result)
			}
		}
		_ = inW.Close()
		if err := <-done; err != nil {
			t.Fatalf("%s bridge exit err: %v", clientName, err)
		}
	}

	runBridgeClient("client-1")
	runBridgeClient("client-2")

	stats := gw.Pool().Stats()
	if len(stats) != 1 || stats[0].ColdStarts != 1 || stats[0].TotalCalls != 2 {
		t.Fatalf("expected 2 bridge clients to share 1 cold start and 2 total calls, got %+v", stats)
	}
}

func TestBridgeAutoRecoversAfterDaemonSessionReset(t *testing.T) {
	var expiredOnce atomic.Bool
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
		if msg.Method == "initialize" {
			w.Header().Set("Mcp-Session-Id", "old-sess")
			writeJSONNoEscape(w, &jsonrpc.Message{
				JSONRPC: jsonrpc.Version,
				ID:      msg.ID,
				Result:  json.RawMessage(`{"protocolVersion":"2024-11-05","capabilities":{},"serverInfo":{"name":"mcplazy","version":"1.2.0"}}`),
			})
			return
		}
		// Simulate daemon restart rejecting old-sess once with 404 before execution.
		if r.Header.Get("Mcp-Session-Id") == "old-sess" && expiredOnce.CompareAndSwap(false, true) {
			writeJSONRPCError(w, http.StatusNotFound, jsonrpc.CodeInvalidRequest, "unknown or expired Mcp-Session-Id")
			return
		}
		if r.Header.Get("Mcp-Session-Id") != "" {
			t.Errorf("expected cleared Mcp-Session-Id on retry, got %q", r.Header.Get("Mcp-Session-Id"))
		}
		writeJSONNoEscape(w, &jsonrpc.Message{
			JSONRPC: jsonrpc.Version,
			ID:      msg.ID,
			Result:  json.RawMessage(`{"ok":true}`),
		})
	}))
	defer srv.Close()

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := ServeBridge(context.Background(), inR, outW, BridgeOptions{
			Endpoint: srv.URL,
			Client:   srv.Client(),
		})
		_ = outW.Close()
		done <- err
	}()

	reader := jsonrpc.NewReader(outR)
	_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`+"\n")
	if _, err := reader.ReadMessage(); err != nil {
		t.Fatalf("init read: %v", err)
	}
	_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":2,"method":"ping","params":{}}`+"\n")
	resp, err := reader.ReadMessage()
	if err != nil {
		t.Fatalf("ping read: %v", err)
	}
	if resp.Error != nil || !strings.Contains(string(resp.Result), `"ok":true`) {
		t.Fatalf("expected bridge auto-recovery on 404 session reset, got resp=%+v", resp)
	}
	_ = inW.Close()
	if err := <-done; err != nil {
		t.Fatalf("bridge exit: %v", err)
	}
}

func TestHTTPBearerCaseInsensitiveAndClientResponseAccepted(t *testing.T) {
	if !authorizedBearer("bearer tok123", "tok123") || !authorizedBearer("BEARER  tok123 ", "tok123") {
		t.Fatalf("expected case-insensitive Bearer header to succeed")
	}
	if authorizedBearer("Basic tok123", "tok123") {
		t.Fatalf("expected non-Bearer scheme to be rejected")
	}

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

	ts := httptest.NewServer(gw.HTTPHandler(HTTPOptions{AuthToken: "tok123"}))
	defer ts.Close()

	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":7,"result":{}}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "bearer tok123")
	resp, err := ts.Client().Do(req)
	if err != nil || resp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted for client JSON-RPC response, got resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	// Invalid MCP-Protocol-Version header must return 400 Bad Request.
	badVerReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":8,"method":"ping"}`))
	badVerReq.Header.Set("Content-Type", "application/json")
	badVerReq.Header.Set("Authorization", "Bearer tok123")
	badVerReq.Header.Set("MCP-Protocol-Version", "1999-01-01")
	badVerResp, err := ts.Client().Do(badVerReq)
	if err != nil || badVerResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for unsupported MCP-Protocol-Version header, got resp=%v err=%v", badVerResp, err)
	}
	_ = badVerResp.Body.Close()
}

func TestHTTPSessionStoreExpiresIdleSessionAfterTTL(t *testing.T) {
	store := newHTTPSessionStore()
	sid := store.create("")
	if !store.touch(sid, "") {
		t.Fatalf("fresh session should be valid")
	}
	store.mu.Lock()
	store.sessions[sid] = httpSessionEntry{lastSeen: time.Now().Add(-sessionTTL - time.Minute)}
	store.mu.Unlock()
	if store.touch(sid, "") {
		t.Fatalf("session older than sessionTTL should be rejected and evicted")
	}
}
