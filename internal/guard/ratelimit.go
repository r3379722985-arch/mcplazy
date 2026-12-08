package guard

import (
	"fmt"
	"sync"
	"time"
)

type tokenBucket struct {
	tokens   float64
	capacity float64
	ratePerS float64
	lastRef  time.Time
}

// RateLimiter enforces per-server token-bucket call rate limits at zero cold-start.
type RateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*tokenBucket
}

// NewRateLimiter creates a thread-safe per-server RateLimiter.
func NewRateLimiter() *RateLimiter {
	return &RateLimiter{
		buckets: make(map[string]*tokenBucket),
	}
}

// Allow checks whether server may execute another call under perMin / burst limits.
// perMin <= 0 disables rate limiting for that server.
func (r *RateLimiter) Allow(server string, perMin, burst int) error {
	if perMin <= 0 {
		return nil
	}
	capTokens := float64(burst)
	if burst <= 0 {
		// Default burst allows short spikes up to perMin (capped at 10 when perMin > 10) or perMin itself.
		def := perMin / 6
		if def < 1 {
			def = 1
		}
		if perMin < def {
			def = perMin
		}
		capTokens = float64(def)
	}
	ratePerSec := float64(perMin) / 60.0
	now := time.Now()

	r.mu.Lock()
	defer r.mu.Unlock()

	b, ok := r.buckets[server]
	if !ok || b.capacity != capTokens || b.ratePerS != ratePerSec {
		b = &tokenBucket{
			tokens:   capTokens,
			capacity: capTokens,
			ratePerS: ratePerSec,
			lastRef:  now,
		}
		r.buckets[server] = b
	} else {
		elapsed := now.Sub(b.lastRef).Seconds()
		if elapsed > 0 {
			b.tokens += elapsed * b.ratePerS
			if b.tokens > b.capacity {
				b.tokens = b.capacity
			}
			b.lastRef = now
		}
	}

	if b.tokens < 1.0 {
		waitSec := (1.0 - b.tokens) / b.ratePerS
		return fmt.Errorf("rate limit exceeded for server %q (%d/min, retry in %.1fs)", server, perMin, waitSec)
	}
	b.tokens -= 1.0
	return nil
}

// Reset clears all rate-limiter buckets (called on config hot-reload).
func (r *RateLimiter) Reset() {
	r.mu.Lock()
	r.buckets = make(map[string]*tokenBucket)
	r.mu.Unlock()
}
