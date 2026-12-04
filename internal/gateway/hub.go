package gateway

import "sync"

const maxHubSubscribers = 64

type uiHub struct {
	mu     sync.Mutex
	closed bool
	subs   map[chan struct{}]struct{}
}

func newUIHub() *uiHub {
	return &uiHub{
		subs: make(map[chan struct{}]struct{}),
	}
}

// Subscribe registers a buffered signal channel. Returns ok=false if closed or at subscriber cap.
func (h *uiHub) Subscribe() (<-chan struct{}, func(), bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed || len(h.subs) >= maxHubSubscribers {
		return nil, func() {}, false
	}
	ch := make(chan struct{}, 1)
	h.subs[ch] = struct{}{}
	unsub := func() {
		h.mu.Lock()
		delete(h.subs, ch)
		h.mu.Unlock()
	}
	return ch, unsub, true
}

// Notify wakes all active SSE subscribers without blocking.
func (h *uiHub) Notify() {
	h.mu.Lock()
	for ch := range h.subs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	h.mu.Unlock()
}

// Close closes all subscriber channels so long-lived SSE handlers exit immediately.
func (h *uiHub) Close() {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	h.closed = true
	for ch := range h.subs {
		close(ch)
		delete(h.subs, ch)
	}
	h.mu.Unlock()
}
