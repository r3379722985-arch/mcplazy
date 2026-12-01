package pool

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/r3379722985-arch/mcplazy/internal/config"
)

// ErrPoolClosed is returned when calling a pool that has been shut down.
var ErrPoolClosed = errors.New("process pool is closed")

// ServerState represents the lifecycle state of a managed downstream server.
type ServerState string

const (
	StateStopped  ServerState = "stopped"
	StateStarting ServerState = "starting"
	StateRunning  ServerState = "running"
	StateStopping ServerState = "stopping"
)

// ServerStats holds runtime metrics for a single downstream server.
type ServerStats struct {
	Name         string      `json:"name"`
	State        ServerState `json:"state"`
	InFlight     int         `json:"in_flight"`
	ColdStarts   int64       `json:"cold_starts"`
	IdleReaps    int64       `json:"idle_reaps"`
	Crashes      int64       `json:"crashes"`
	TotalCalls   int64       `json:"total_calls"`
	LastActiveAt *time.Time  `json:"last_active_at,omitempty"`
}

type syncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (sw *syncWriter) Write(p []byte) (int, error) {
	sw.mu.Lock()
	defer sw.mu.Unlock()
	return sw.w.Write(p)
}

type managedServer struct {
	name string
	cfg  config.ServerConfig

	mu           sync.Mutex
	state        ServerState
	proc         *Process
	waitCh       chan struct{} // always non-nil while state is StateStarting or StateStopping
	inFlight     int
	lastActiveAt time.Time

	coldStarts int64
	idleReaps  int64
	crashes    int64
	totalCalls int64
}

// Pool manages lazy cold-start, connection reuse, and idle reaping for downstream MCP servers.
type Pool struct {
	servers      map[string]*managedServer
	reapInterval time.Duration
	stderrSink   io.Writer

	baseCtx    context.Context
	baseCancel context.CancelFunc
	closed     atomic.Bool
	stopCh     chan struct{}
	stopOnce   sync.Once
	wg         sync.WaitGroup
}

// New creates a Pool and starts its background idle reaper.
func New(cfg *config.Config, stderrSink io.Writer) *Pool {
	var safeSink io.Writer
	if stderrSink != nil {
		safeSink = &syncWriter{w: stderrSink}
	}
	baseCtx, baseCancel := context.WithCancel(context.Background())
	p := &Pool{
		servers:      make(map[string]*managedServer, len(cfg.Servers)),
		reapInterval: cfg.ReapInterval.Duration,
		stderrSink:   safeSink,
		baseCtx:      baseCtx,
		baseCancel:   baseCancel,
		stopCh:       make(chan struct{}),
	}
	for name, sc := range cfg.Servers {
		if sc.Disabled {
			continue
		}
		p.servers[name] = &managedServer{
			name:  name,
			cfg:   sc,
			state: StateStopped,
		}
	}
	p.wg.Add(1)
	go p.reaperLoop()
	return p
}

// ServerNames returns sorted names of enabled servers.
func (p *Pool) ServerNames() []string {
	names := make([]string, 0, len(p.servers))
	for name := range p.servers {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// IsRunning reports whether the named server is currently running.
func (p *Pool) IsRunning(name string) bool {
	ms, ok := p.servers[name]
	if !ok {
		return false
	}
	ms.mu.Lock()
	defer ms.mu.Unlock()
	return ms.state == StateRunning && ms.proc != nil && ms.proc.Alive()
}

// Call invokes a JSON-RPC method on the named downstream server, cold-starting it if needed.
func (p *Pool) Call(ctx context.Context, serverName, method string, params any) (json.RawMessage, error) {
	if p.closed.Load() {
		return nil, ErrPoolClosed
	}
	ms, ok := p.servers[serverName]
	if !ok {
		return nil, fmt.Errorf("unknown server %q", serverName)
	}

	proc, err := p.acquire(ctx, ms)
	if err != nil {
		return nil, err
	}

	callCtx, cancel := context.WithTimeout(ctx, ms.cfg.CallTimeout.Duration)
	defer cancel()

	res, callErr := proc.Call(callCtx, method, params)

	// Only tear down the process if the downstream call itself timed out (not caller cancel).
	serverTimedOut := callErr != nil && ctx.Err() == nil && errors.Is(callCtx.Err(), context.DeadlineExceeded)
	p.release(ms, proc, serverTimedOut)
	return res, callErr
}

// acquire guarantees single-flight cold start and avoids racing with idle reaping or pool shutdown.
func (p *Pool) acquire(ctx context.Context, ms *managedServer) (*Process, error) {
	for {
		if p.closed.Load() {
			return nil, ErrPoolClosed
		}

		ms.mu.Lock()
		switch ms.state {
		case StateRunning:
			if ms.proc != nil && ms.proc.Alive() {
				ms.inFlight++
				ms.totalCalls++
				ms.lastActiveAt = time.Now()
				proc := ms.proc
				ms.mu.Unlock()
				return proc, nil
			}
			// Process died unexpectedly; clean up and fall through to restart.
			ms.proc = nil
			ms.state = StateStopped
			ms.crashes++
			ms.mu.Unlock()
			continue

		case StateStarting, StateStopping:
			waitCh := ms.waitCh
			ms.mu.Unlock()
			if waitCh == nil {
				continue
			}
			select {
			case <-waitCh:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}

		case StateStopped:
			if p.closed.Load() {
				ms.mu.Unlock()
				return nil, ErrPoolClosed
			}
			ms.state = StateStarting
			waitCh := make(chan struct{})
			ms.waitCh = waitCh
			ms.mu.Unlock()

			// Tie startup context to both caller ctx and pool shutdown ctx.
			startCtx, cancel := context.WithCancel(ctx)
			stopCancel := context.AfterFunc(p.baseCtx, cancel)
			proc, err := StartProcess(startCtx, ms.name, ms.cfg, p.stderrSink)
			stopCancel()
			cancel()

			ms.mu.Lock()
			if err != nil {
				ms.state = StateStopped
				ms.waitCh = nil
				close(waitCh)
				ms.mu.Unlock()
				return nil, err
			}
			if p.closed.Load() {
				ms.state = StateStopped
				ms.waitCh = nil
				close(waitCh)
				ms.mu.Unlock()
				proc.Close()
				return nil, ErrPoolClosed
			}
			ms.proc = proc
			ms.state = StateRunning
			ms.coldStarts++
			ms.inFlight++
			ms.totalCalls++
			ms.lastActiveAt = time.Now()
			ms.waitCh = nil
			close(waitCh)
			ms.mu.Unlock()

			go p.watchCrash(ms, proc)
			return proc, nil
		}
	}
}

func (p *Pool) watchCrash(ms *managedServer, proc *Process) {
	<-proc.Done()
	ms.mu.Lock()
	defer ms.mu.Unlock()
	if ms.proc == proc && ms.state == StateRunning {
		ms.proc = nil
		ms.state = StateStopped
		ms.crashes++
	}
}

func (p *Pool) release(ms *managedServer, proc *Process, timedOut bool) {
	var toKill *Process
	var waitCh chan struct{}

	ms.mu.Lock()
	if ms.inFlight > 0 {
		ms.inFlight--
	}
	ms.lastActiveAt = time.Now()
	// Only tear down a timed-out process when no other healthy calls are in flight on it.
	if timedOut && ms.inFlight == 0 && ms.proc == proc && ms.state == StateRunning {
		ms.state = StateStopping
		ms.proc = nil
		waitCh = make(chan struct{})
		ms.waitCh = waitCh
		toKill = proc
	}
	ms.mu.Unlock()

	if toKill != nil {
		toKill.Close()
		ms.mu.Lock()
		ms.state = StateStopped
		ms.waitCh = nil
		close(waitCh)
		ms.mu.Unlock()
	}
}

func (p *Pool) reaperLoop() {
	defer p.wg.Done()
	ticker := time.NewTicker(p.reapInterval)
	defer ticker.Stop()
	for {
		select {
		case <-p.stopCh:
			return
		case <-ticker.C:
			p.reapIdle(time.Now())
		}
	}
}

func (p *Pool) reapIdle(now time.Time) {
	for _, ms := range p.servers {
		ms.mu.Lock()
		if ms.state != StateRunning || ms.inFlight > 0 || ms.proc == nil {
			ms.mu.Unlock()
			continue
		}
		if now.Sub(ms.lastActiveAt) < ms.cfg.IdleTimeout.Duration {
			ms.mu.Unlock()
			continue
		}
		ms.state = StateStopping
		proc := ms.proc
		ms.proc = nil
		waitCh := make(chan struct{})
		ms.waitCh = waitCh
		ms.idleReaps++
		ms.mu.Unlock()

		proc.Close()

		ms.mu.Lock()
		ms.state = StateStopped
		ms.waitCh = nil
		close(waitCh)
		ms.mu.Unlock()
	}
}

// StopIfIdle shuts down a server only if it is currently running with zero in-flight calls.
func (p *Pool) StopIfIdle(name string) {
	ms, ok := p.servers[name]
	if !ok {
		return
	}
	ms.mu.Lock()
	if ms.state != StateRunning || ms.inFlight > 0 || ms.proc == nil {
		ms.mu.Unlock()
		return
	}
	proc := ms.proc
	ms.proc = nil
	ms.state = StateStopping
	waitCh := make(chan struct{})
	ms.waitCh = waitCh
	ms.mu.Unlock()

	proc.Close()

	ms.mu.Lock()
	ms.state = StateStopped
	ms.waitCh = nil
	close(waitCh)
	ms.mu.Unlock()
}

// StopServer explicitly shuts down a single server if running.
func (p *Pool) StopServer(name string) {
	ms, ok := p.servers[name]
	if !ok {
		return
	}
	p.stopManaged(ms)
}

func (p *Pool) stopManaged(ms *managedServer) {
	for {
		ms.mu.Lock()
		switch ms.state {
		case StateStopped:
			ms.mu.Unlock()
			return
		case StateStarting, StateStopping:
			waitCh := ms.waitCh
			ms.mu.Unlock()
			if waitCh != nil {
				<-waitCh
			}
			continue
		case StateRunning:
			proc := ms.proc
			ms.proc = nil
			ms.state = StateStopping
			waitCh := make(chan struct{})
			ms.waitCh = waitCh
			ms.mu.Unlock()

			if proc != nil {
				proc.Close()
			}

			ms.mu.Lock()
			ms.state = StateStopped
			ms.waitCh = nil
			close(waitCh)
			ms.mu.Unlock()
			return
		}
	}
}

// Stats returns a snapshot of all managed servers' runtime states.
func (p *Pool) Stats() []ServerStats {
	names := p.ServerNames()
	out := make([]ServerStats, 0, len(names))
	for _, name := range names {
		ms := p.servers[name]
		ms.mu.Lock()
		var lastActive *time.Time
		if !ms.lastActiveAt.IsZero() {
			t := ms.lastActiveAt
			lastActive = &t
		}
		out = append(out, ServerStats{
			Name:         ms.name,
			State:        ms.state,
			InFlight:     ms.inFlight,
			ColdStarts:   ms.coldStarts,
			IdleReaps:    ms.idleReaps,
			Crashes:      ms.crashes,
			TotalCalls:   ms.totalCalls,
			LastActiveAt: lastActive,
		})
		ms.mu.Unlock()
	}
	return out
}

// Close stops the reaper, aborts in-flight startups, and shuts down all downstream servers cleanly.
func (p *Pool) Close() {
	p.closed.Store(true)
	p.baseCancel()
	p.stopOnce.Do(func() {
		close(p.stopCh)
	})
	p.wg.Wait()

	var wg sync.WaitGroup
	for _, ms := range p.servers {
		wg.Add(1)
		go func(m *managedServer) {
			defer wg.Done()
			p.stopManaged(m)
		}(ms)
	}
	wg.Wait()
}
