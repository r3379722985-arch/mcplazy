package pool

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/r3379722985-arch/mcplazy/internal/config"
	"github.com/r3379722985-arch/mcplazy/internal/jsonrpc"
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
	Name             string       `json:"name"`
	Transport        string       `json:"transport"`
	State            ServerState  `json:"state"`
	KeepWarm         bool         `json:"keep_warm,omitempty"`
	CircuitState     CircuitState `json:"circuit_state"`
	CircuitTrips     int64        `json:"circuit_trips,omitempty"`
	CircuitOpenUntil *time.Time   `json:"circuit_open_until,omitempty"`
	InFlight         int          `json:"in_flight"`
	ColdStarts       int64        `json:"cold_starts"`
	IdleReaps        int64        `json:"idle_reaps"`
	LRUEvictions     int64        `json:"lru_evictions,omitempty"`
	Crashes          int64        `json:"crashes"`
	TotalCalls       int64        `json:"total_calls"`
	MemoryBytes      uint64       `json:"memory_bytes,omitempty"`
	MemoryMB         float64      `json:"memory_mb,omitempty"`
	LastActiveAt     *time.Time   `json:"last_active_at,omitempty"`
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
	retired      bool
	state        ServerState
	proc         Client
	waitCh       chan struct{} // always non-nil while state is StateStarting or StateStopping
	slotCh       chan struct{} // closed and replaced whenever inFlight decrements
	inFlight     int
	lastActiveAt time.Time
	breaker      circuitBreaker

	coldStarts   int64
	idleReaps    int64
	lruEvictions int64
	crashes      int64
	totalCalls   int64
}

func newManagedServer(name string, sc config.ServerConfig) *managedServer {
	return &managedServer{
		name:    name,
		cfg:     sc,
		state:   StateStopped,
		slotCh:  make(chan struct{}),
		breaker: newCircuitBreaker(),
	}
}

// Pool manages lazy cold-start, connection reuse, circuit breaking, LRU process budgets, and idle reaping.
type Pool struct {
	startMu      sync.Mutex // serializes cold-start budget checks & LRU eviction
	mu           sync.RWMutex
	servers      map[string]*managedServer
	maxRunning   int
	reapInterval time.Duration
	stderrSink   io.Writer

	baseCtx    context.Context
	baseCancel context.CancelFunc
	closed     atomic.Bool
	stopCh     chan struct{}
	stopOnce   sync.Once
	wg         sync.WaitGroup

	onChangeMu sync.RWMutex
	onChange   func()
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
		maxRunning:   cfg.MaxRunningServers,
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
		p.servers[name] = newManagedServer(name, sc)
	}
	p.wg.Add(1)
	go p.reaperLoop()
	return p
}

// SetOnChange registers an optional callback invoked outside pool locks when server states change.
func (p *Pool) SetOnChange(fn func()) {
	p.onChangeMu.Lock()
	p.onChange = fn
	p.onChangeMu.Unlock()
}

func (p *Pool) notifyChange() {
	p.onChangeMu.RLock()
	fn := p.onChange
	p.onChangeMu.RUnlock()
	if fn != nil {
		fn()
	}
}

// Reload applies updated server definitions without restarting the gateway.
// Unchanged servers preserve running connections; removed/disabled/reconfigured servers are stopped.
func (p *Pool) Reload(cfg *config.Config) (added, updated, removed []string) {
	added = make([]string, 0)
	updated = make([]string, 0)
	removed = make([]string, 0)
	p.mu.Lock()
	p.maxRunning = cfg.MaxRunningServers

	var toStop []*managedServer
	replaced := make(map[string]struct{})
	for name, oldMS := range p.servers {
		newSC, exists := cfg.Servers[name]
		if !exists || newSC.Disabled {
			delete(p.servers, name)
			toStop = append(toStop, oldMS)
			removed = append(removed, name)
			continue
		}
		oldMS.mu.Lock()
		sameSpec := oldMS.cfg.SameLaunchSpec(newSC)
		oldMS.mu.Unlock()
		if !sameSpec {
			delete(p.servers, name)
			toStop = append(toStop, oldMS)
			p.servers[name] = newManagedServer(name, newSC)
			replaced[name] = struct{}{}
			updated = append(updated, name)
		}
	}

	var inPlace []*managedServer
	for name, newSC := range cfg.Servers {
		if newSC.Disabled {
			continue
		}
		if _, justReplaced := replaced[name]; justReplaced {
			continue
		}
		if existing, exists := p.servers[name]; exists {
			inPlace = append(inPlace, existing)
		} else {
			p.servers[name] = newManagedServer(name, newSC)
			added = append(added, name)
		}
	}
	p.mu.Unlock()

	// Update in-place configs (timeouts, keepWarm, maxConcurrent, breaker, policy) outside p.mu.
	for _, ms := range inPlace {
		newSC := cfg.Servers[ms.name]
		ms.mu.Lock()
		ms.cfg = newSC
		ms.breaker.reset()
		close(ms.slotCh)
		ms.slotCh = make(chan struct{})
		ms.mu.Unlock()
	}

	// Mark removed/replaced servers retired and wake any slot waiters before stopping them,
	// so concurrent acquire() calls never spawn orphaned processes on a retired managedServer.
	for _, oldMS := range toStop {
		oldMS.mu.Lock()
		oldMS.retired = true
		close(oldMS.slotCh)
		oldMS.slotCh = make(chan struct{})
		oldMS.mu.Unlock()
		p.stopManaged(oldMS)
	}

	// Enforce lowered maxRunningServers immediately on idle servers.
	p.startMu.Lock()
	_ = p.evictLRUIfNeeded(nil, true)
	p.startMu.Unlock()

	sort.Strings(added)
	sort.Strings(updated)
	sort.Strings(removed)
	p.notifyChange()
	return added, updated, removed
}

// ServerNames returns sorted names of enabled servers.
func (p *Pool) ServerNames() []string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	names := make([]string, 0, len(p.servers))
	for name := range p.servers {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func (p *Pool) getServer(name string) (*managedServer, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	ms, ok := p.servers[name]
	return ms, ok
}

func (p *Pool) snapshotServers() []*managedServer {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]*managedServer, 0, len(p.servers))
	for _, ms := range p.servers {
		out = append(out, ms)
	}
	return out
}

// IsRunning reports whether the named server is currently running.
func (p *Pool) IsRunning(name string) bool {
	ms, ok := p.getServer(name)
	if !ok {
		return false
	}
	ms.mu.Lock()
	defer ms.mu.Unlock()
	return ms.state == StateRunning && ms.proc != nil && ms.proc.Alive()
}

// ServerCapabilities returns the MCP capabilities advertised by the currently running server.
func (p *Pool) ServerCapabilities(name string) ServerCapabilities {
	ms, ok := p.getServer(name)
	if !ok {
		return ServerCapabilities{}
	}
	ms.mu.Lock()
	defer ms.mu.Unlock()
	if ms.proc != nil {
		return ms.proc.Capabilities()
	}
	return ServerCapabilities{}
}

// Call invokes a JSON-RPC method on the named downstream server, enforcing circuit breaking and lazy start.
func (p *Pool) Call(ctx context.Context, serverName, method string, params any) (json.RawMessage, error) {
	if p.closed.Load() {
		return nil, ErrPoolClosed
	}
	ms, ok := p.getServer(serverName)
	if !ok {
		return nil, fmt.Errorf("unknown server %q", serverName)
	}

	for attempt := 0; attempt < 2; attempt++ {
		proc, callTimeout, isProbe, err := p.acquire(ctx, ms)
		if err != nil {
			return nil, err
		}

		callCtx, cancel := context.WithTimeout(ctx, callTimeout)
		res, callErr := proc.Call(callCtx, method, params)
		timedOutErr := callCtx.Err()
		cancel()

		// Remote HTTP session expiry (HTTP 404 before execution): transparently re-initialize once without tripping breaker.
		if attempt == 0 && errors.Is(callErr, errSessionExpired) && ctx.Err() == nil && !p.closed.Load() {
			p.release(ms, proc, false, isProbe, false, true)
			continue
		}

		// Classify outcome for circuit breaker: only genuine infrastructure failures (crash/timeout) trip it.
		// Intentional gateway stops (stop_server / reload / Close) and caller cancels never trip the breaker.
		serverTimedOut := callErr != nil && ctx.Err() == nil && errors.Is(timedOutErr, context.DeadlineExceeded)
		var rpcErr *jsonrpc.Error
		isAppError := callErr != nil && errors.As(callErr, &rpcErr)
		isNonInfraAbort := callErr != nil && (ctx.Err() != nil || proc.ClosedByGateway() || p.closed.Load())
		isInfraFailure := callErr != nil && !isAppError && !isNonInfraAbort

		p.release(ms, proc, serverTimedOut, isProbe, isInfraFailure, isNonInfraAbort)
		return res, callErr
	}
	return nil, errors.New("unreachable")
}

// evictLRUIfNeeded ensures active server count stays within maxRunning (or strictly below if inclusive=false).
// Caller must hold p.startMu.
func (p *Pool) evictLRUIfNeeded(exclude *managedServer, inclusive bool) error {
	p.mu.RLock()
	maxRun := p.maxRunning
	var candidates []*managedServer
	if maxRun > 0 {
		candidates = make([]*managedServer, 0, len(p.servers))
		for _, ms := range p.servers {
			candidates = append(candidates, ms)
		}
	}
	p.mu.RUnlock()

	if maxRun <= 0 {
		return nil
	}

	for {
		activeCount := 0
		var victim *managedServer
		var oldest time.Time

		for _, ms := range candidates {
			ms.mu.Lock()
			if !ms.cfg.IsRemote() && (ms.state == StateRunning || ms.state == StateStarting) {
				activeCount++
				if ms != exclude && ms.state == StateRunning && ms.inFlight == 0 && !ms.cfg.KeepWarm && ms.proc != nil {
					if victim == nil || ms.lastActiveAt.Before(oldest) {
						victim = ms
						oldest = ms.lastActiveAt
					}
				}
			}
			ms.mu.Unlock()
		}

		if inclusive {
			if activeCount <= maxRun {
				return nil
			}
		} else if activeCount < maxRun {
			return nil
		}
		if victim == nil {
			return fmt.Errorf("maxRunningServers (%d) reached and no idle evictable server is available", maxRun)
		}

		victim.mu.Lock()
		if victim.state != StateRunning || victim.inFlight > 0 || victim.cfg.KeepWarm || victim.proc == nil {
			victim.mu.Unlock()
			continue
		}
		proc := victim.proc
		victim.proc = nil
		victim.state = StateStopping
		waitCh := make(chan struct{})
		victim.waitCh = waitCh
		victim.lruEvictions++
		victim.mu.Unlock()

		proc.Close()

		victim.mu.Lock()
		victim.state = StateStopped
		victim.waitCh = nil
		close(waitCh)
		victim.mu.Unlock()
		p.notifyChange()
	}
}

// acquire guarantees single-flight cold start, circuit-breaker enforcement on every wake-up,
// concurrency limiting, LRU budget enforcement, and safe shutdown.
func (p *Pool) acquire(ctx context.Context, ms *managedServer) (Client, time.Duration, bool, error) {
	probeHeld := false
	cancelProbe := func() {
		if probeHeld {
			ms.mu.Lock()
			ms.breaker.onCancel(true)
			ms.mu.Unlock()
			probeHeld = false
		}
	}

	for {
		if p.closed.Load() {
			cancelProbe()
			return nil, 0, false, ErrPoolClosed
		}

		ms.mu.Lock()
		if ms.retired {
			ms.breaker.onCancel(probeHeld)
			ms.mu.Unlock()
			return nil, 0, false, fmt.Errorf("server %q was reloaded or removed", ms.name)
		}
		if !probeHeld {
			isProbe, cbErr := ms.breaker.allow(ms.name, time.Now(), ms.cfg.CircuitThreshold)
			if cbErr != nil {
				ms.mu.Unlock()
				return nil, 0, false, cbErr
			}
			probeHeld = isProbe
		}

		if ms.cfg.MaxConcurrent > 0 && ms.inFlight >= ms.cfg.MaxConcurrent {
			slotCh := ms.slotCh
			ms.mu.Unlock()
			select {
			case <-slotCh:
				continue
			case <-p.stopCh:
				cancelProbe()
				return nil, 0, false, ErrPoolClosed
			case <-ctx.Done():
				cancelProbe()
				return nil, 0, false, ctx.Err()
			}
		}

		switch ms.state {
		case StateRunning:
			if ms.proc != nil && ms.proc.Alive() {
				ms.inFlight++
				ms.totalCalls++
				ms.lastActiveAt = time.Now()
				proc := ms.proc
				timeout := ms.cfg.CallTimeout.Duration
				ms.mu.Unlock()
				return proc, timeout, probeHeld, nil
			}
			// Process exited or expired; clean up and fall through to restart.
			crashed := ms.proc != nil && !ms.proc.ClosedByGateway()
			ms.proc = nil
			ms.state = StateStopped
			if crashed {
				ms.crashes++
			}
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
			case <-p.stopCh:
				cancelProbe()
				return nil, 0, false, ErrPoolClosed
			case <-ctx.Done():
				cancelProbe()
				return nil, 0, false, ctx.Err()
			}

		case StateStopped:
			if p.closed.Load() {
				ms.breaker.onCancel(probeHeld)
				ms.mu.Unlock()
				return nil, 0, false, ErrPoolClosed
			}
			ms.mu.Unlock()

			// Serialize cold-start budget checks so concurrent local cold starts never exceed maxRunningServers.
			p.startMu.Lock()
			if p.closed.Load() {
				p.startMu.Unlock()
				cancelProbe()
				return nil, 0, false, ErrPoolClosed
			}
			// Re-check state before evicting: if another caller already started this server while we waited
			// on startMu, fall through to the StateStarting/StateRunning path instead of counting ms against budget.
			ms.mu.Lock()
			if ms.retired {
				ms.breaker.onCancel(probeHeld)
				ms.mu.Unlock()
				p.startMu.Unlock()
				return nil, 0, false, fmt.Errorf("server %q was reloaded or removed", ms.name)
			}
			if ms.state != StateStopped {
				ms.mu.Unlock()
				p.startMu.Unlock()
				continue
			}
			isRemote := ms.cfg.IsRemote()
			ms.mu.Unlock()

			if !isRemote {
				if err := p.evictLRUIfNeeded(ms, false); err != nil {
					p.startMu.Unlock()
					cancelProbe()
					return nil, 0, false, err
				}
			}

			ms.mu.Lock()
			if ms.retired {
				ms.breaker.onCancel(probeHeld)
				ms.mu.Unlock()
				p.startMu.Unlock()
				return nil, 0, false, fmt.Errorf("server %q was reloaded or removed", ms.name)
			}
			if !probeHeld {
				isProbe, cbErr := ms.breaker.allow(ms.name, time.Now(), ms.cfg.CircuitThreshold)
				if cbErr != nil {
					ms.mu.Unlock()
					p.startMu.Unlock()
					return nil, 0, false, cbErr
				}
				probeHeld = isProbe
			}
			if ms.state != StateStopped {
				ms.mu.Unlock()
				p.startMu.Unlock()
				continue
			}
			if ms.cfg.MaxConcurrent > 0 && ms.inFlight >= ms.cfg.MaxConcurrent {
				ms.mu.Unlock()
				p.startMu.Unlock()
				continue
			}
			ms.state = StateStarting
			waitCh := make(chan struct{})
			ms.waitCh = waitCh
			cfgSnap := ms.cfg
			ms.mu.Unlock()
			p.startMu.Unlock()

			// Tie startup context to both caller ctx and pool shutdown ctx.
			startCtx, cancel := context.WithCancel(ctx)
			stopCancel := context.AfterFunc(p.baseCtx, cancel)
			proc, err := StartClient(startCtx, ms.name, cfgSnap, p.stderrSink)
			stopCancel()
			cancel()

			ms.mu.Lock()
			if err != nil {
				ms.state = StateStopped
				ms.waitCh = nil
				if ctx.Err() != nil || p.closed.Load() {
					ms.breaker.onCancel(probeHeld)
				} else {
					ms.breaker.onInfraFailure(time.Now(), ms.cfg.CircuitThreshold, ms.cfg.CircuitCooldown.Duration, probeHeld)
				}
				close(waitCh)
				ms.mu.Unlock()
				return nil, 0, false, err
			}
			if p.closed.Load() || ms.retired {
				retired := ms.retired
				ms.state = StateStopped
				ms.waitCh = nil
				ms.breaker.onCancel(probeHeld)
				close(waitCh)
				ms.mu.Unlock()
				proc.Close()
				if retired {
					return nil, 0, false, fmt.Errorf("server %q was reloaded or removed", ms.name)
				}
				return nil, 0, false, ErrPoolClosed
			}
			ms.proc = proc
			ms.state = StateRunning
			ms.coldStarts++
			ms.inFlight++
			ms.totalCalls++
			ms.lastActiveAt = time.Now()
			timeout := ms.cfg.CallTimeout.Duration
			ms.waitCh = nil
			close(waitCh)
			ms.mu.Unlock()

			go p.watchCrash(ms, proc)
			p.notifyChange()
			return proc, timeout, probeHeld, nil
		}
	}
}

func (p *Pool) watchCrash(ms *managedServer, proc Client) {
	<-proc.Done()
	changed := false
	ms.mu.Lock()
	if ms.proc == proc && ms.state == StateRunning {
		ms.proc = nil
		ms.state = StateStopped
		if !proc.ClosedByGateway() {
			ms.crashes++
		}
		changed = true
	}
	ms.mu.Unlock()
	if changed {
		p.notifyChange()
	}
}

func (p *Pool) release(ms *managedServer, proc Client, timedOut, isProbe, isInfraFailure, isCallerCancel bool) {
	var toKill Client
	var waitCh chan struct{}

	now := time.Now()
	ms.mu.Lock()
	if ms.inFlight > 0 {
		ms.inFlight--
	}
	close(ms.slotCh)
	ms.slotCh = make(chan struct{})
	ms.lastActiveAt = now

	switch {
	case isCallerCancel:
		ms.breaker.onCancel(isProbe)
	case isInfraFailure:
		ms.breaker.onInfraFailure(now, ms.cfg.CircuitThreshold, ms.cfg.CircuitCooldown.Duration, isProbe)
	default:
		ms.breaker.onSuccess(isProbe)
	}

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
		p.notifyChange()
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
	for _, ms := range p.snapshotServers() {
		ms.mu.Lock()
		if ms.state != StateRunning || ms.inFlight > 0 || ms.cfg.KeepWarm || ms.proc == nil {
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
		p.notifyChange()
	}
}

// StopIfIdle shuts down a server only if it is currently running with zero in-flight calls and not keepWarm.
func (p *Pool) StopIfIdle(name string) {
	ms, ok := p.getServer(name)
	if !ok {
		return
	}
	ms.mu.Lock()
	if ms.state != StateRunning || ms.inFlight > 0 || ms.cfg.KeepWarm || ms.proc == nil {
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
	p.notifyChange()
}

// StopServer explicitly shuts down a single server if running (even if keepWarm) and resets its circuit breaker.
func (p *Pool) StopServer(name string) {
	ms, ok := p.getServer(name)
	if !ok {
		return
	}
	p.stopManaged(ms)
	ms.mu.Lock()
	ms.breaker.reset()
	ms.mu.Unlock()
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
			p.notifyChange()
			return
		}
	}
}

// Stats returns a snapshot of all managed servers' runtime states, circuit breakers, and memory footprints.
func (p *Pool) Stats() []ServerStats {
	servers := p.snapshotServers()
	sort.Slice(servers, func(i, j int) bool {
		return servers[i].name < servers[j].name
	})

	now := time.Now()
	out := make([]ServerStats, 0, len(servers))
	for _, ms := range servers {
		ms.mu.Lock()
		var lastActive *time.Time
		if !ms.lastActiveAt.IsZero() {
			t := ms.lastActiveAt
			lastActive = &t
		}
		var proc Client
		if ms.state == StateRunning {
			proc = ms.proc
		}
		cbState, cbTrips, cbUntil := ms.breaker.snapshot(now)
		st := ServerStats{
			Name:             ms.name,
			Transport:        ms.cfg.Transport(),
			State:            ms.state,
			KeepWarm:         ms.cfg.KeepWarm,
			CircuitState:     cbState,
			CircuitTrips:     cbTrips,
			CircuitOpenUntil: cbUntil,
			InFlight:         ms.inFlight,
			ColdStarts:       ms.coldStarts,
			IdleReaps:        ms.idleReaps,
			LRUEvictions:     ms.lruEvictions,
			Crashes:          ms.crashes,
			TotalCalls:       ms.totalCalls,
			LastActiveAt:     lastActive,
		}
		ms.mu.Unlock()

		// Sample OS memory footprint outside ms.mu so frequent /api/state polls never block calls.
		if proc != nil {
			memBytes := proc.MemoryBytes()
			if memBytes > 0 {
				st.MemoryBytes = memBytes
				st.MemoryMB = math.Round(float64(memBytes)/(1024*1024)*100) / 100
			}
		}
		out = append(out, st)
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
	for _, ms := range p.snapshotServers() {
		wg.Add(1)
		go func(m *managedServer) {
			defer wg.Done()
			p.stopManaged(m)
		}(ms)
	}
	wg.Wait()
}
