package gateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"time"
)

const maxResultCacheEntries = 512

// CacheStats reports read-only result cache and Single-Flight coalescing metrics.
type CacheStats struct {
	Hits          int64 `json:"hits"`
	Misses        int64 `json:"misses"`
	Coalesced     int64 `json:"coalesced"`
	Invalidations int64 `json:"invalidations"`
	Entries       int   `json:"entries"`
}

// CachedCallResult carries the processed downstream tool output and metadata through ResultCache.
type CachedCallResult struct {
	Result     json.RawMessage
	Redactions int
	Spilled    bool
	SpillPath  string
	Cacheable  bool
}

type cachedOutcome struct {
	server     string
	result     json.RawMessage
	redactions int
	expiresAt  time.Time
	lastUsed   time.Time
}

type inflightCall struct {
	server    string
	done      chan struct{}
	res       CachedCallResult
	err       error
	canceled  bool
}

// ResultCache implements bounded TTL caching with per-key Single-Flight coalescing
// and per-server write-barrier invalidation.
type ResultCache struct {
	mu       sync.Mutex
	entries  map[string]*cachedOutcome
	inflight map[string]*inflightCall
	gen      map[string]uint64 // per-server write-barrier generation counter

	hits          atomic.Int64
	misses        atomic.Int64
	coalesced     atomic.Int64
	invalidations atomic.Int64
}

func newResultCache() *ResultCache {
	return &ResultCache{
		entries:  make(map[string]*cachedOutcome),
		inflight: make(map[string]*inflightCall),
		gen:      make(map[string]uint64),
	}
}

func cacheKey(server, tool string, normalizedArgs json.RawMessage) string {
	canon := normalizedArgs
	dec := json.NewDecoder(bytes.NewReader(normalizedArgs))
	dec.UseNumber()
	var parsed any
	if err := dec.Decode(&parsed); err == nil {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if enc.Encode(parsed) == nil {
			canon = bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
		}
	}
	sum := sha256.Sum256(canon)
	return server + "\x00" + tool + "\x00" + hex.EncodeToString(sum[:])
}

// Do returns a cached outcome or coalesces concurrent identical calls via Single-Flight.
// If fn returns Cacheable=true and err==nil, the result is stored for ttl unless a write-barrier occurred mid-flight.
func (c *ResultCache) Do(
	ctx context.Context,
	server, tool string,
	normalizedArgs json.RawMessage,
	ttl time.Duration,
	fn func(context.Context) (CachedCallResult, error),
) (out CachedCallResult, fromCache bool, err error) {
	key := cacheKey(server, tool, normalizedArgs)

	for {
		now := time.Now()
		c.mu.Lock()
		if ent, ok := c.entries[key]; ok {
			if now.Before(ent.expiresAt) {
				ent.lastUsed = now
				resCopy := append(json.RawMessage(nil), ent.result...)
				red := ent.redactions
				c.mu.Unlock()
				c.hits.Add(1)
				return CachedCallResult{Result: resCopy, Redactions: red, Cacheable: true}, true, nil
			}
			delete(c.entries, key)
		}

		if existing, ok := c.inflight[key]; ok {
			c.mu.Unlock()
			select {
			case <-existing.done:
				// If leader aborted due to its own caller cancellation, retry cleanly instead of failing followers.
				if existing.canceled && ctx.Err() == nil {
					continue
				}
				c.coalesced.Add(1)
				cp := existing.res
				cp.Result = append(json.RawMessage(nil), existing.res.Result...)
				return cp, existing.err == nil, existing.err
			case <-ctx.Done():
				return CachedCallResult{}, false, ctx.Err()
			}
		}

		// Become the Single-Flight leader.
		startGen := c.gen[server]
		flight := &inflightCall{
			server: server,
			done:   make(chan struct{}),
		}
		c.inflight[key] = flight
		c.mu.Unlock()
		c.misses.Add(1)

		completed := false
		var res CachedCallResult
		var callErr error
		func() {
			defer func() {
				if !completed {
					c.mu.Lock()
					flight.err = errors.New("cached tool execution panicked")
					if c.inflight[key] == flight {
						delete(c.inflight, key)
					}
					close(flight.done)
					c.mu.Unlock()
				}
			}()
			res, callErr = fn(ctx)
			completed = true
		}()

		wasCanceled := callErr != nil && (errors.Is(callErr, context.Canceled) || errors.Is(callErr, context.DeadlineExceeded)) && ctx.Err() != nil

		c.mu.Lock()
		flight.res = res
		flight.res.Result = append(json.RawMessage(nil), res.Result...)
		flight.err = callErr
		flight.canceled = wasCanceled
		if c.inflight[key] == flight {
			delete(c.inflight, key)
		}

		// Only populate cache if call succeeded, is cacheable, and no write-barrier invalidated this server while in flight.
		if callErr == nil && res.Cacheable && ttl > 0 && c.gen[server] == startGen {
			nowStore := time.Now()
			c.entries[key] = &cachedOutcome{
				server:     server,
				result:     append(json.RawMessage(nil), res.Result...),
				redactions: res.Redactions,
				expiresAt:  nowStore.Add(ttl),
				lastUsed:   nowStore,
			}
			c.evictIfFullLocked(nowStore)
		}
		close(flight.done)
		c.mu.Unlock()

		return res, false, callErr
	}
}

func (c *ResultCache) evictIfFullLocked(now time.Time) {
	if len(c.entries) <= maxResultCacheEntries {
		return
	}
	for k, e := range c.entries {
		if !now.Before(e.expiresAt) {
			delete(c.entries, k)
		}
	}
	for len(c.entries) > maxResultCacheEntries {
		var oldestKey string
		var oldestTime time.Time
		for k, e := range c.entries {
			if oldestKey == "" || e.lastUsed.Before(oldestTime) {
				oldestKey = k
				oldestTime = e.lastUsed
			}
		}
		if oldestKey == "" {
			break
		}
		delete(c.entries, oldestKey)
	}
}

// InvalidateServer flushes all cached entries for server, detaches any pre-write in-flight calls,
// and bumps its write-barrier generation so post-write reads never coalesce onto stale flights.
func (c *ResultCache) InvalidateServer(server string) {
	c.mu.Lock()
	c.gen[server]++
	removed := false
	for k, e := range c.entries {
		if e.server == server {
			delete(c.entries, k)
			removed = true
		}
	}
	for k, f := range c.inflight {
		if f.server == server {
			delete(c.inflight, k)
		}
	}
	c.mu.Unlock()
	if removed {
		c.invalidations.Add(1)
	}
}

// InvalidateAll flushes the entire result cache and detaches in-flight flights (called on config reload).
func (c *ResultCache) InvalidateAll() {
	c.mu.Lock()
	had := len(c.entries) > 0
	for srv := range c.gen {
		c.gen[srv]++
	}
	c.entries = make(map[string]*cachedOutcome)
	c.inflight = make(map[string]*inflightCall)
	c.mu.Unlock()
	if had {
		c.invalidations.Add(1)
	}
}

// Snapshot returns current cache hit/miss/coalesce statistics.
func (c *ResultCache) Snapshot() CacheStats {
	c.mu.Lock()
	n := len(c.entries)
	c.mu.Unlock()
	return CacheStats{
		Hits:          c.hits.Load(),
		Misses:        c.misses.Load(),
		Coalesced:     c.coalesced.Load(),
		Invalidations: c.invalidations.Load(),
		Entries:       n,
	}
}
