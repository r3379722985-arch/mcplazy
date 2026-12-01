package pool

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"testing"
	"time"

	"github.com/r3379722985-arch/mcplazy/internal/config"
	"github.com/r3379722985-arch/mcplazy/internal/jsonrpc"
)

// TestHelperProcess acts as a real stdio Mock MCP Server subprocess (or sleeping grandchild).
func TestHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_GRANDCHILD_SLEEP") == "1" {
		time.Sleep(30 * time.Second)
		os.Exit(0)
	}
	if os.Getenv("GO_WANT_MOCK_MCP") != "1" {
		return
	}
	defer os.Exit(0)

	// Emit stderr noise and a stray non-JSON stdout line to verify resilience.
	fmt.Fprintln(os.Stderr, "mock server booting")
	fmt.Fprintln(os.Stdout, "stray non-json startup notice")

	reader := jsonrpc.NewReader(os.Stdin)
	writer := jsonrpc.NewWriter(os.Stdout)

	for {
		msg, err := reader.ReadMessage()
		if err != nil {
			if err == io.EOF {
				return
			}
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
				"serverInfo":      map[string]any{"name": "mock-mcp", "version": "0.2.3"},
			})
			_ = writer.WriteMessage(resp)

		case "tools/list":
			resp, _ := jsonrpc.NewResponse(msg.ID, map[string]any{
				"tools": []map[string]any{
					{
						"name":        "echo",
						"description": "Echo input text",
						"inputSchema": map[string]any{"type": "object"},
					},
				},
			})
			_ = writer.WriteMessage(resp)

		case "tools/call":
			var p struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			}
			_ = json.Unmarshal(msg.Params, &p)
			switch p.Name {
			case "crash":
				os.Exit(2)
			case "fork_hold":
				// Spawn a grandchild inheriting stdout/stderr, then exit after responding.
				gc := exec.Command(os.Args[0], "-test.run=TestHelperProcess", "--")
				gc.Env = append(os.Environ(), "GO_WANT_GRANDCHILD_SLEEP=1")
				gc.Stdout = os.Stdout
				gc.Stderr = os.Stderr
				_ = gc.Start()
			case "slow":
				time.Sleep(300 * time.Millisecond)
			}
			resp, _ := jsonrpc.NewResponse(msg.ID, map[string]any{
				"content": []map[string]any{
					{"type": "text", "text": "ok:" + p.Name},
				},
			})
			_ = writer.WriteMessage(resp)

		default:
			_ = writer.WriteMessage(jsonrpc.NewErrorResponse(msg.ID, jsonrpc.CodeMethodNotFound, "unknown method"))
		}
	}
}

func newTestConfig(idle, reap time.Duration) *config.Config {
	cfg := &config.Config{
		IdleTimeout:    config.Duration{Duration: idle},
		StartupTimeout: config.Duration{Duration: 10 * time.Second},
		CallTimeout:    config.Duration{Duration: 10 * time.Second},
		ReapInterval:   config.Duration{Duration: reap},
		Servers: map[string]config.ServerConfig{
			"mock": {
				Command: os.Args[0],
				Args:    []string{"-test.run=TestHelperProcess", "--"},
				Env:     map[string]string{"GO_WANT_MOCK_MCP": "1"},
			},
		},
	}
	cfg.ApplyDefaults("")
	return cfg
}

func TestPoolLazyStartReuseAndIdleReap(t *testing.T) {
	cfg := newTestConfig(250*time.Millisecond, 50*time.Millisecond)
	var stderr bytes.Buffer
	p := New(cfg, &stderr)
	defer p.Close()

	// 1. Starts with 0 processes.
	st := p.Stats()
	if len(st) != 1 || st[0].State != StateStopped || st[0].ColdStarts != 0 {
		t.Fatalf("expected stopped with 0 cold starts, got %+v", st)
	}
	if st[0].LastActiveAt != nil {
		t.Fatalf("expected nil LastActiveAt before first call, got %v", st[0].LastActiveAt)
	}

	// 2. Concurrent calls should trigger exactly 1 cold start (single-flight).
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := p.Call(context.Background(), "mock", "tools/call", map[string]any{"name": "echo"})
			if err != nil {
				t.Errorf("concurrent call failed: %v", err)
			}
		}()
	}
	wg.Wait()

	st = p.Stats()
	if st[0].ColdStarts != 1 || st[0].TotalCalls != 4 || st[0].State != StateRunning {
		t.Fatalf("expected 1 cold start & 4 calls & running, got %+v", st[0])
	}

	// 3. Wait for idle timeout to reap the process.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		st = p.Stats()
		if st[0].State == StateStopped && st[0].IdleReaps == 1 {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if st[0].State != StateStopped || st[0].IdleReaps != 1 {
		t.Fatalf("expected server reaped after idle timeout, got %+v", st[0])
	}

	// 4. Crash recovery: crash the process, then verify immediate retry cold-starts cleanly.
	_, err := p.Call(context.Background(), "mock", "tools/call", map[string]any{"name": "crash"})
	if err == nil {
		t.Fatalf("expected error when mock server crashes")
	}
	_, err = p.Call(context.Background(), "mock", "tools/call", map[string]any{"name": "echo"})
	if err != nil {
		t.Fatalf("expected automatic recovery after crash, got: %v", err)
	}
}

func TestPoolStopDoesNotHangOnGrandchildPipeHold(t *testing.T) {
	cfg := newTestConfig(30*time.Second, 5*time.Second)
	var stderr bytes.Buffer
	p := New(cfg, &stderr)
	defer p.Close()

	if _, err := p.Call(context.Background(), "mock", "tools/call", map[string]any{"name": "fork_hold"}); err != nil {
		t.Fatalf("fork_hold call failed: %v", err)
	}

	done := make(chan struct{})
	go func() {
		p.StopServer("mock")
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(6 * time.Second):
		t.Fatalf("StopServer hung while grandchild held inherited pipes")
	}

	st := p.Stats()
	if st[0].State != StateStopped {
		t.Fatalf("expected stopped after StopServer, got %+v", st[0])
	}
}

func TestPoolStopIfIdlePreservesInFlightCall(t *testing.T) {
	cfg := newTestConfig(30*time.Second, 5*time.Second)
	var stderr bytes.Buffer
	p := New(cfg, &stderr)
	defer p.Close()

	// Warm up server first.
	if _, err := p.Call(context.Background(), "mock", "tools/call", map[string]any{"name": "echo"}); err != nil {
		t.Fatalf("warmup failed: %v", err)
	}

	errCh := make(chan error, 1)
	go func() {
		_, err := p.Call(context.Background(), "mock", "tools/call", map[string]any{"name": "slow"})
		errCh <- err
	}()

	time.Sleep(60 * time.Millisecond)
	p.StopIfIdle("mock") // Must NOT kill the in-flight slow call.

	if err := <-errCh; err != nil {
		t.Fatalf("StopIfIdle killed an in-flight call: %v", err)
	}

	// Now idle -> StopIfIdle should stop it.
	p.StopIfIdle("mock")
	st := p.Stats()
	if st[0].State != StateStopped {
		t.Fatalf("expected stopped after idle StopIfIdle, got %+v", st[0])
	}
}
