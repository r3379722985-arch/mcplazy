package pool

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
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
				"serverInfo":      map[string]any{"name": "mock-mcp", "version": "1.2.0"},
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
				gc := exec.Command(os.Args[0], "-test.run=TestHelperProcess", "--")
				gc.Env = append(os.Environ(), "GO_WANT_GRANDCHILD_SLEEP=1")
				gc.Stdout = os.Stdout
				gc.Stderr = os.Stderr
				_ = gc.Start()
			case "reverse_ping":
				srvReq := &jsonrpc.Message{
					JSONRPC: jsonrpc.Version,
					ID:      json.RawMessage(`"srv-ping-1"`),
					Method:  "ping",
				}
				_ = writer.WriteMessage(srvReq)
				reply, rErr := reader.ReadMessage()
				if rErr != nil || !reply.IsResponse() || reply.Error != nil {
					_ = writer.WriteMessage(jsonrpc.NewErrorResponse(msg.ID, jsonrpc.CodeInternalError, "client failed to answer server ping"))
					continue
				}
			case "slow":
				time.Sleep(250 * time.Millisecond)
			}
			tag := os.Getenv("MOCK_TAG")
			resp, _ := jsonrpc.NewResponse(msg.ID, map[string]any{
				"content": []map[string]any{
					{"type": "text", "text": "ok:" + p.Name + ":" + tag},
				},
			})
			_ = writer.WriteMessage(resp)

		default:
			_ = writer.WriteMessage(jsonrpc.NewErrorResponse(msg.ID, jsonrpc.CodeMethodNotFound, "unknown method"))
		}
	}
}

func mockServerCfg(tag string) config.ServerConfig {
	return config.ServerConfig{
		Command: os.Args[0],
		Args:    []string{"-test.run=TestHelperProcess", "--"},
		Env:     map[string]string{"GO_WANT_MOCK_MCP": "1", "MOCK_TAG": tag},
	}
}

func newTestConfig(idle, reap time.Duration) *config.Config {
	cfg := &config.Config{
		IdleTimeout:    config.Duration{Duration: idle},
		StartupTimeout: config.Duration{Duration: 10 * time.Second},
		CallTimeout:    config.Duration{Duration: 10 * time.Second},
		ReapInterval:   config.Duration{Duration: reap},
		Servers: map[string]config.ServerConfig{
			"mock": mockServerCfg("v1"),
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

	st := p.Stats()
	if len(st) != 1 || st[0].State != StateStopped || st[0].ColdStarts != 0 {
		t.Fatalf("expected stopped with 0 cold starts, got %+v", st)
	}
	if st[0].LastActiveAt != nil {
		t.Fatalf("expected nil LastActiveAt before first call, got %v", st[0].LastActiveAt)
	}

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

	_, err := p.Call(context.Background(), "mock", "tools/call", map[string]any{"name": "crash"})
	if err == nil {
		t.Fatalf("expected error when mock server crashes")
	}
	_, err = p.Call(context.Background(), "mock", "tools/call", map[string]any{"name": "echo"})
	if err != nil {
		t.Fatalf("expected automatic recovery after crash, got: %v", err)
	}
}

func TestPoolLRUEvictionKeepWarmAndConcurrencyLimit(t *testing.T) {
	sWarm := mockServerCfg("warm")
	sWarm.KeepWarm = true

	sA := mockServerCfg("a")
	sB := mockServerCfg("b")
	sB.MaxConcurrent = 1

	cfg := &config.Config{
		IdleTimeout:       config.Duration{Duration: 150 * time.Millisecond},
		StartupTimeout:    config.Duration{Duration: 10 * time.Second},
		CallTimeout:       config.Duration{Duration: 10 * time.Second},
		ReapInterval:      config.Duration{Duration: 40 * time.Millisecond},
		MaxRunningServers: 2,
		Servers: map[string]config.ServerConfig{
			"warm": sWarm,
			"a":    sA,
			"b":    sB,
		},
	}
	cfg.ApplyDefaults("")

	var stderr bytes.Buffer
	p := New(cfg, &stderr)
	defer p.Close()

	// Start "warm" and "a" (reaches maxRunningServers=2).
	if _, err := p.Call(context.Background(), "warm", "tools/call", map[string]any{"name": "echo"}); err != nil {
		t.Fatalf("call warm: %v", err)
	}
	if _, err := p.Call(context.Background(), "a", "tools/call", map[string]any{"name": "echo"}); err != nil {
		t.Fatalf("call a: %v", err)
	}

	// Calling "b" must evict "a" (LRU non-keepWarm), keeping "warm" alive.
	if _, err := p.Call(context.Background(), "b", "tools/call", map[string]any{"name": "echo"}); err != nil {
		t.Fatalf("call b: %v", err)
	}

	for _, st := range p.Stats() {
		switch st.Name {
		case "warm":
			if st.State != StateRunning {
				t.Fatalf("expected keepWarm server to stay running, got %+v", st)
			}
		case "a":
			if st.State != StateStopped || st.LRUEvictions != 1 {
				t.Fatalf("expected server a LRU-evicted, got %+v", st)
			}
		case "b":
			if st.State != StateRunning {
				t.Fatalf("expected server b running, got %+v", st)
			}
		}
	}

	// Wait for the idle reaper: "b" should be reaped, while "warm" remains running!
	// Poll until the reaper finishes (it may legitimately sit in StateStopping for a
	// while on loaded CI runners); a fixed sleep made this assertion flaky there.
	deadline := time.Now().Add(5 * time.Second)
	for {
		var bState, warmState ServerState
		for _, st := range p.Stats() {
			switch st.Name {
			case "warm":
				warmState = st.State
			case "b":
				bState = st.State
			}
		}
		if warmState != StateRunning {
			t.Fatalf("expected keepWarm server exempt from idle reaper, got %+v", p.Stats())
		}
		if bState == StateStopped {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected non-keepWarm server b reaped within 5s, got %+v", p.Stats())
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Verify MaxConcurrent=1 serializes concurrent calls on "b" without failing.
	var completed atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := p.Call(context.Background(), "b", "tools/call", map[string]any{"name": "slow"}); err != nil {
				t.Errorf("serialized call failed: %v", err)
			} else {
				completed.Add(1)
			}
		}()
	}
	wg.Wait()
	if completed.Load() != 3 {
		t.Fatalf("expected all 3 serialized calls to succeed, got %d", completed.Load())
	}
}

func TestPoolReloadConfig(t *testing.T) {
	cfg1 := &config.Config{
		IdleTimeout:    config.Duration{Duration: 30 * time.Second},
		StartupTimeout: config.Duration{Duration: 10 * time.Second},
		CallTimeout:    config.Duration{Duration: 10 * time.Second},
		ReapInterval:   config.Duration{Duration: 5 * time.Second},
		Servers: map[string]config.ServerConfig{
			"keep":   mockServerCfg("v1"),
			"change": mockServerCfg("v1"),
			"drop":   mockServerCfg("v1"),
		},
	}
	cfg1.ApplyDefaults("")

	var stderr bytes.Buffer
	p := New(cfg1, &stderr)
	defer p.Close()

	for _, name := range []string{"keep", "change", "drop"} {
		if _, err := p.Call(context.Background(), name, "tools/call", map[string]any{"name": "echo"}); err != nil {
			t.Fatalf("warmup %s: %v", name, err)
		}
	}

	cfg2 := &config.Config{
		IdleTimeout:    config.Duration{Duration: 30 * time.Second},
		StartupTimeout: config.Duration{Duration: 10 * time.Second},
		CallTimeout:    config.Duration{Duration: 10 * time.Second},
		ReapInterval:   config.Duration{Duration: 5 * time.Second},
		Servers: map[string]config.ServerConfig{
			"keep":   mockServerCfg("v1"), // identical launch spec -> stays running!
			"change": mockServerCfg("v2"), // env changed -> restarted on next call
			"added":  mockServerCfg("new"),
		},
	}
	cfg2.ApplyDefaults("")

	added, updated, removed := p.Reload(cfg2)
	if len(added) != 1 || added[0] != "added" || len(updated) != 1 || updated[0] != "change" || len(removed) != 1 || removed[0] != "drop" {
		t.Fatalf("unexpected reload diff: added=%v updated=%v removed=%v", added, updated, removed)
	}

	for _, st := range p.Stats() {
		if st.Name == "keep" && (st.State != StateRunning || st.ColdStarts != 1) {
			t.Fatalf("expected unchanged server 'keep' to stay warm, got %+v", st)
		}
		if st.Name == "change" && st.State != StateStopped {
			t.Fatalf("expected reconfigured server 'change' to be stopped, got %+v", st)
		}
	}

	raw, err := p.Call(context.Background(), "change", "tools/call", map[string]any{"name": "echo"})
	if err != nil || !bytes.Contains(raw, []byte("ok:echo:v2")) {
		t.Fatalf("expected updated env v2 after reload, got raw=%s err=%v", raw, err)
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

	if _, err := p.Call(context.Background(), "mock", "tools/call", map[string]any{"name": "echo"}); err != nil {
		t.Fatalf("warmup failed: %v", err)
	}

	errCh := make(chan error, 1)
	go func() {
		_, err := p.Call(context.Background(), "mock", "tools/call", map[string]any{"name": "slow"})
		errCh <- err
	}()

	time.Sleep(60 * time.Millisecond)
	p.StopIfIdle("mock")

	if err := <-errCh; err != nil {
		t.Fatalf("StopIfIdle killed an in-flight call: %v", err)
	}

	p.StopIfIdle("mock")
	st := p.Stats()
	if st[0].State != StateStopped {
		t.Fatalf("expected stopped after idle StopIfIdle, got %+v", st[0])
	}
}

func TestPoolConcurrentColdStartsRespectMaxRunning(t *testing.T) {
	cfg := &config.Config{
		IdleTimeout:       config.Duration{Duration: 30 * time.Second},
		StartupTimeout:    config.Duration{Duration: 10 * time.Second},
		CallTimeout:       config.Duration{Duration: 10 * time.Second},
		ReapInterval:      config.Duration{Duration: 5 * time.Second},
		MaxRunningServers: 1,
		Servers: map[string]config.ServerConfig{
			"s1": mockServerCfg("1"),
			"s2": mockServerCfg("2"),
			"s3": mockServerCfg("3"),
		},
	}
	cfg.ApplyDefaults("")

	var stderr bytes.Buffer
	p := New(cfg, &stderr)
	defer p.Close()

	var wg sync.WaitGroup
	for _, name := range []string{"s1", "s2", "s3"} {
		wg.Add(1)
		go func(srv string) {
			defer wg.Done()
			_, _ = p.Call(context.Background(), srv, "tools/call", map[string]any{"name": "echo"})
		}(name)
	}
	wg.Wait()

	running := 0
	for _, st := range p.Stats() {
		if st.State == StateRunning {
			running++
		}
	}
	if running > 1 {
		t.Fatalf("expected at most 1 running server under maxRunningServers=1, got %d", running)
	}
}

func TestPoolCircuitBreakerOpenHalfOpenAndRecover(t *testing.T) {
	srv := mockServerCfg("cb")
	srv.CircuitThreshold = 2
	srv.CircuitCooldown = config.Duration{Duration: 150 * time.Millisecond}

	cfg := &config.Config{
		IdleTimeout:    config.Duration{Duration: 30 * time.Second},
		StartupTimeout: config.Duration{Duration: 10 * time.Second},
		CallTimeout:    config.Duration{Duration: 10 * time.Second},
		ReapInterval:   config.Duration{Duration: 5 * time.Second},
		Servers: map[string]config.ServerConfig{
			"cb": srv,
		},
	}
	cfg.ApplyDefaults("")

	var stderr bytes.Buffer
	p := New(cfg, &stderr)
	defer p.Close()

	// 2 consecutive crashes trip the breaker.
	for i := 0; i < 2; i++ {
		if _, err := p.Call(context.Background(), "cb", "tools/call", map[string]any{"name": "crash"}); err == nil {
			t.Fatalf("expected crash %d to fail", i+1)
		}
	}

	st := p.Stats()
	if st[0].CircuitState != CircuitOpen || st[0].CircuitTrips != 1 {
		t.Fatalf("expected circuit open with 1 trip, got %+v", st[0])
	}
	startsBefore := st[0].ColdStarts

	// Immediate call must fail fast without triggering a cold start.
	_, err := p.Call(context.Background(), "cb", "tools/call", map[string]any{"name": "echo"})
	if err == nil || !bytes.Contains([]byte(err.Error()), []byte("circuit breaker open")) {
		t.Fatalf("expected fast-fail circuit breaker open error, got: %v", err)
	}
	if p.Stats()[0].ColdStarts != startsBefore {
		t.Fatalf("open circuit unexpectedly cold-started server")
	}

	// Wait for cooldown -> Half-Open probe succeeds -> Circuit closes cleanly.
	time.Sleep(180 * time.Millisecond)
	if _, err := p.Call(context.Background(), "cb", "tools/call", map[string]any{"name": "echo"}); err != nil {
		t.Fatalf("expected half-open probe to succeed, got: %v", err)
	}
	st = p.Stats()
	if st[0].CircuitState != CircuitClosed {
		t.Fatalf("expected circuit closed after successful probe, got %+v", st[0])
	}
}

func TestPoolIntentionalStopDoesNotTripCircuitBreaker(t *testing.T) {
	srv := mockServerCfg("stopcb")
	srv.CircuitThreshold = 1
	srv.CircuitCooldown = config.Duration{Duration: 5 * time.Second}

	cfg := &config.Config{
		IdleTimeout:    config.Duration{Duration: 30 * time.Second},
		StartupTimeout: config.Duration{Duration: 10 * time.Second},
		CallTimeout:    config.Duration{Duration: 10 * time.Second},
		ReapInterval:   config.Duration{Duration: 5 * time.Second},
		Servers: map[string]config.ServerConfig{
			"stopcb": srv,
		},
	}
	cfg.ApplyDefaults("")

	var stderr bytes.Buffer
	p := New(cfg, &stderr)
	defer p.Close()

	if _, err := p.Call(context.Background(), "stopcb", "tools/call", map[string]any{"name": "echo"}); err != nil {
		t.Fatalf("warmup failed: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		_, err := p.Call(context.Background(), "stopcb", "tools/call", map[string]any{"name": "slow"})
		done <- err
	}()

	time.Sleep(50 * time.Millisecond)
	p.StopServer("stopcb")
	<-done

	st := p.Stats()[0]
	if st.CircuitState != CircuitClosed || st.CircuitTrips != 0 {
		t.Fatalf("intentional StopServer must not trip circuit breaker, got %+v", st)
	}
}

func TestPoolRepliesToDownstreamServerPingRequest(t *testing.T) {
	cfg := &config.Config{
		IdleTimeout:    config.Duration{Duration: 10 * time.Second},
		StartupTimeout: config.Duration{Duration: 5 * time.Second},
		CallTimeout:    config.Duration{Duration: 3 * time.Second},
		ReapInterval:   config.Duration{Duration: 5 * time.Second},
		Servers: map[string]config.ServerConfig{
			"mock": mockServerCfg("rping"),
		},
	}
	cfg.ApplyDefaults("")

	var stderr bytes.Buffer
	p := New(cfg, &stderr)
	defer p.Close()

	raw, err := p.Call(context.Background(), "mock", "tools/call", map[string]any{"name": "reverse_ping"})
	if err != nil || !strings.Contains(string(raw), "ok:reverse_ping:rping") {
		t.Fatalf("expected server-initiated ping request to be answered cleanly, got raw=%s err=%v", raw, err)
	}
}

func TestPoolConcurrentColdStartAtMaxRunningBudget(t *testing.T) {
	warmCfg := mockServerCfg("warm")
	warmCfg.KeepWarm = true

	cfg := &config.Config{
		IdleTimeout:       config.Duration{Duration: 30 * time.Second},
		StartupTimeout:    config.Duration{Duration: 5 * time.Second},
		CallTimeout:       config.Duration{Duration: 5 * time.Second},
		ReapInterval:      config.Duration{Duration: 5 * time.Second},
		MaxRunningServers: 2,
		Servers: map[string]config.ServerConfig{
			"warm": warmCfg,
			"b":    mockServerCfg("b"),
		},
	}
	cfg.ApplyDefaults("")

	var stderr bytes.Buffer
	p := New(cfg, &stderr)
	defer p.Close()

	// Occupy 1 of 2 slots permanently with keepWarm server.
	if _, err := p.Call(context.Background(), "warm", "tools/call", map[string]any{"name": "echo"}); err != nil {
		t.Fatalf("warm start failed: %v", err)
	}

	// Repeatedly stop "b" and hammer it with concurrent cold starts at exact maxRunningServers=2 budget.
	for round := 0; round < 12; round++ {
		p.StopServer("b")
		var wg sync.WaitGroup
		errCh := make(chan error, 8)
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, err := p.Call(context.Background(), "b", "tools/call", map[string]any{"name": "echo"})
				if err != nil {
					errCh <- err
				}
			}()
		}
		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatalf("round %d concurrent cold-start failed spuriously: %v", round+1, err)
		}
	}
}

func TestPoolRetiredManagedServerRejectsLateAcquire(t *testing.T) {
	cfg := &config.Config{
		IdleTimeout:    config.Duration{Duration: 30 * time.Second},
		StartupTimeout: config.Duration{Duration: 5 * time.Second},
		CallTimeout:    config.Duration{Duration: 5 * time.Second},
		ReapInterval:   config.Duration{Duration: 5 * time.Second},
		Servers: map[string]config.ServerConfig{
			"ephemeral": mockServerCfg("v1"),
		},
	}
	cfg.ApplyDefaults("")

	var stderr bytes.Buffer
	p := New(cfg, &stderr)
	defer p.Close()

	oldMS, ok := p.getServer("ephemeral")
	if !ok {
		t.Fatalf("expected ephemeral server")
	}

	// Reload removes "ephemeral" and retires oldMS.
	cfg2 := &config.Config{
		IdleTimeout:    config.Duration{Duration: 30 * time.Second},
		StartupTimeout: config.Duration{Duration: 5 * time.Second},
		CallTimeout:    config.Duration{Duration: 5 * time.Second},
		ReapInterval:   config.Duration{Duration: 5 * time.Second},
		Servers: map[string]config.ServerConfig{
			"other": mockServerCfg("v2"),
		},
	}
	cfg2.ApplyDefaults("")
	p.Reload(cfg2)

	// A racing acquire() holding oldMS must fail cleanly without spawning an orphaned process.
	if _, _, _, err := p.acquire(context.Background(), oldMS); err == nil || !strings.Contains(err.Error(), "reloaded or removed") {
		t.Fatalf("expected retired managedServer acquire to fail cleanly, got err=%v", err)
	}
}
