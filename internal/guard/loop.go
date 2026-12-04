package guard

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"sync"
	"time"
)

const maxLoopEntries = 2048

// LoopDetector detects repeated identical tool invocations within a sliding time window.
type LoopDetector struct {
	mu      sync.Mutex
	history map[string][]time.Time
}

// NewLoopDetector creates a thread-safe LoopDetector.
func NewLoopDetector() *LoopDetector {
	return &LoopDetector{
		history: make(map[string][]time.Time),
	}
}

// Check records a tool call and returns an error if the same (server, tool, args)
// would reach >= threshold invocations within window. threshold <= 0 disables detection.
// Blocked calls are not recorded so the lockout window expires naturally.
func (d *LoopDetector) Check(server, tool string, args json.RawMessage, threshold int, window time.Duration) error {
	if threshold <= 0 {
		return nil
	}
	if window <= 0 {
		window = 60 * time.Second
	}

	key := loopKey(server, tool, args)
	now := time.Now()
	cutoff := now.Add(-window)

	d.mu.Lock()
	defer d.mu.Unlock()

	times := d.history[key]
	kept := times[:0]
	for _, ts := range times {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}

	// If threshold-1 calls already occurred in this window, this call is the Nth -> block without extending window.
	if len(kept)+1 >= threshold {
		d.history[key] = kept
		return fmt.Errorf("loop detected: tool %q on server %q was called %d times with identical arguments within %s; stop retrying and try a different approach", tool, server, len(kept)+1, window.Round(time.Millisecond))
	}

	kept = append(kept, now)
	d.history[key] = kept

	// Prevent unbounded map growth on long-lived gateways.
	if len(d.history) > 512 {
		for k, list := range d.history {
			if len(list) == 0 || !list[len(list)-1].After(cutoff) {
				delete(d.history, k)
			}
		}
	}
	if len(d.history) > maxLoopEntries {
		type entry struct {
			key  string
			last time.Time
		}
		all := make([]entry, 0, len(d.history))
		for k, list := range d.history {
			var last time.Time
			if len(list) > 0 {
				last = list[len(list)-1]
			}
			all = append(all, entry{key: k, last: last})
		}
		sort.Slice(all, func(i, j int) bool { return all[i].last.Before(all[j].last) })
		excess := len(all) - maxLoopEntries
		for i := 0; i < excess; i++ {
			delete(d.history, all[i].key)
		}
	}
	return nil
}

// Reset clears recorded call history (e.g. on config reload).
func (d *LoopDetector) Reset() {
	d.mu.Lock()
	d.history = make(map[string][]time.Time)
	d.mu.Unlock()
}

func loopKey(server, tool string, args json.RawMessage) string {
	// Canonicalize JSON arguments so key-order differences still match.
	canon := args
	if decoded, err := decodeWithNumber(args); err == nil {
		if b, mErr := marshalNoEscape(decoded); mErr == nil {
			canon = b
		}
	}
	sum := sha256.Sum256(canon)
	return server + "\x00" + tool + "\x00" + hex.EncodeToString(sum[:])
}
