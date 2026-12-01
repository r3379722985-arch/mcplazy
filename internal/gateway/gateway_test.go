package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/r3379722985-arch/mcplazy/internal/config"
	"github.com/r3379722985-arch/mcplazy/internal/jsonrpc"
)

// TestHelperProcess is a self-bootstrapped Mock MCP Server supporting paginated tools/list.
func TestHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_GW_MOCK") != "1" {
		return
	}
	defer os.Exit(0)

	reader := jsonrpc.NewReader(os.Stdin)
	writer := jsonrpc.NewWriter(os.Stdout)
	for {
		msg, err := reader.ReadMessage()
		if err != nil {
			return
		}
		if msg.IsNotification() {
			continue
		}
		switch msg.Method {
		case "initialize":
			resp, _ := jsonrpc.NewResponse(msg.ID, map[string]any{
				"protocolVersion": "2024-11-05",
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "gw-mock", "version": "0.2.3"},
			})
			_ = writer.WriteMessage(resp)
		case "tools/list":
			var p struct {
				Cursor string `json:"cursor"`
			}
			if len(msg.Params) > 0 {
				_ = json.Unmarshal(msg.Params, &p)
			}
			if p.Cursor == "" {
				resp, _ := jsonrpc.NewResponse(msg.ID, map[string]any{
					"tools": []map[string]any{
						{
							"name":        "ping_tool",
							"description": "Simple ping tool",
							"inputSchema": map[string]any{"type": "object"},
						},
						{
							"name":        "delete_all",
							"description": "Dangerous destructive tool",
							"inputSchema": map[string]any{"type": "object"},
						},
					},
					"nextCursor": "page2",
				})
				_ = writer.WriteMessage(resp)
			} else {
				resp, _ := jsonrpc.NewResponse(msg.ID, map[string]any{
					"tools": []map[string]any{
						{
							"name":        "page2_tool",
							"description": "Tool returned on page 2",
							"inputSchema": map[string]any{"type": "object"},
						},
					},
				})
				_ = writer.WriteMessage(resp)
			}
		case "tools/call":
			var p struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			}
			_ = json.Unmarshal(msg.Params, &p)
			resp, _ := jsonrpc.NewResponse(msg.ID, map[string]any{
				"content": []map[string]any{
					{"type": "text", "text": "pong"},
				},
			})
			_ = writer.WriteMessage(resp)
		}
	}
}

func extractBody(raw json.RawMessage) string {
	var tr struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
	}
	if err := json.Unmarshal(raw, &tr); err == nil && len(tr.Content) > 0 {
		return tr.Content[0].Text
	}
	return string(raw)
}

func TestGatewayEndToEndPaginationPolicyAndStop(t *testing.T) {
	cfg := &config.Config{
		CachePath:      filepath.Join(t.TempDir(), "tools_cache.json"),
		IdleTimeout:    config.Duration{Duration: 30 * time.Second},
		StartupTimeout: config.Duration{Duration: 10 * time.Second},
		CallTimeout:    config.Duration{Duration: 10 * time.Second},
		ReapInterval:   config.Duration{Duration: 1 * time.Second},
		Servers: map[string]config.ServerConfig{
			"demo": {
				Description: "Demo mock server",
				Command:     os.Args[0],
				Args:        []string{"-test.run=TestHelperProcess", "--"},
				Env:         map[string]string{"GO_WANT_GW_MOCK": "1"},
				DenyTools:   []string{"delete_*"},
			},
		},
	}
	cfg.ApplyDefaults("")

	var stderr bytes.Buffer
	gw := New(cfg, &stderr)
	defer gw.Close()

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()

	serveDone := make(chan error, 1)
	go func() {
		err := gw.ServeStdio(context.Background(), inR, outW)
		_ = outW.Close()
		serveDone <- err
	}()

	reqs := []struct {
		payload string
		expect  string
		forbid  string
	}{
		{`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`, `"2024-11-05"`, ""},
		{`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`, `stop_server`, ""},
		{`{"jsonrpc":"2.0","id":3,"method":"resources/list","params":{}}`, `"resources":[]`, ""},
		{`{"jsonrpc":"2.0","id":4,"method":"prompts/list","params":{}}`, `"prompts":[]`, ""},
		// First search_tools without explicit server or refresh auto-discovers uncached servers.
		{`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"search_tools","arguments":{"query":"page2","include_schema":true}}}`, `page2_tool`, `delete_all`},
		{`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"invoke_tool","arguments":{"server":"demo","tool":"delete_all","arguments":{}}}}`, `blocked by policy`, ""},
		// Stringified JSON object arguments should be unwrapped cleanly.
		{`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"invoke_tool","arguments":{"server":"demo","tool":"ping_tool","arguments":"{\"x\":1}"}}}`, `pong`, ""},
		{`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"stop_server","arguments":{"server":"demo"}}}`, `"state":"stopped"`, ""},
		{`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"gateway_stats","arguments":{}}}`, `"state":"stopped"`, ""},
	}

	respReader := jsonrpc.NewReader(outR)
	for i, tc := range reqs {
		if _, err := io.WriteString(inW, tc.payload+"\n"); err != nil {
			t.Fatalf("write req %d: %v", i+1, err)
		}
		resp, err := respReader.ReadMessage()
		if err != nil {
			t.Fatalf("read resp %d: %v", i+1, err)
		}
		body := extractBody(resp.Result)
		if !strings.Contains(body, tc.expect) {
			t.Fatalf("req %d expected %q in body, got: %s", i+1, tc.expect, body)
		}
		if tc.forbid != "" && strings.Contains(body, tc.forbid) {
			t.Fatalf("req %d unexpectedly contained %q in body: %s", i+1, tc.forbid, body)
		}
	}

	_ = inW.Close()
	if err := <-serveDone; err != nil {
		t.Fatalf("ServeStdio failed: %v", err)
	}
}
