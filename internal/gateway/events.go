package gateway

import (
	"sync"
	"time"
	"unicode/utf8"
)

const defaultEventCapacity = 128

// Event represents a single gateway activity record displayed in the Web Console.
type Event struct {
	ID            uint64    `json:"id"`
	Time          time.Time `json:"time"`
	Kind          string    `json:"kind"` // invoke, approval, reload, stop, sync, config
	Profile       string    `json:"profile,omitempty"`
	Server        string    `json:"server,omitempty"`
	Tool          string    `json:"tool,omitempty"`
	ToolHash      string    `json:"tool_hash,omitempty"`
	Status        string    `json:"status"` // ok, error, policy_blocked, validation_rejected, loop_blocked
	DurationMs    int64     `json:"duration_ms"`
	Redactions    int       `json:"redactions,omitempty"`
	Cached        bool      `json:"cached,omitempty"`
	Spilled       bool      `json:"spilled,omitempty"`
	SpillPath     string    `json:"spill_path,omitempty"`
	ArgsPreview   string    `json:"args_preview,omitempty"`
	ArgsJSON      string    `json:"args_json,omitempty"`
	ArgsTruncated bool      `json:"args_truncated,omitempty"`
	ResultPreview string    `json:"result_preview,omitempty"`
	Message       string    `json:"message,omitempty"`
}

type eventLog struct {
	mu       sync.RWMutex
	cap      int
	nextID   uint64
	items    []Event
	head     int
	count    int
	onChange func()
	onRecord func(Event)
}

func newEventLog(capacity int, onChange func()) *eventLog {
	if capacity <= 0 {
		capacity = defaultEventCapacity
	}
	return &eventLog{
		cap:      capacity,
		items:    make([]Event, capacity),
		onChange: onChange,
	}
}

func (l *eventLog) SetOnRecord(fn func(Event)) {
	l.mu.Lock()
	l.onRecord = fn
	l.mu.Unlock()
}

func (l *eventLog) Record(ev Event) {
	if ev.Time.IsZero() {
		ev.Time = time.Now().UTC()
	}
	ev.ArgsPreview = truncateRunes(ev.ArgsPreview, 140)
	if utf8.RuneCountInString(ev.ArgsJSON) > 4096 {
		ev.ArgsJSON = ""
		ev.ArgsTruncated = true
	}
	ev.ResultPreview = truncateRunes(ev.ResultPreview, 1024)
	ev.Message = truncateRunes(ev.Message, 240)

	l.mu.Lock()
	l.nextID++
	ev.ID = l.nextID
	l.items[l.head] = ev
	l.head = (l.head + 1) % l.cap
	if l.count < l.cap {
		l.count++
	}
	cb := l.onChange
	rec := l.onRecord
	l.mu.Unlock()

	if rec != nil {
		rec(ev)
	}
	if cb != nil {
		cb()
	}
}

// Recent returns up to limit most recent events ordered newest-first.
func (l *eventLog) Recent(limit int) []Event {
	l.mu.RLock()
	defer l.mu.RUnlock()

	if l.count == 0 {
		return make([]Event, 0)
	}
	n := l.count
	if limit > 0 && limit < n {
		n = limit
	}
	out := make([]Event, 0, n)
	for i := 0; i < n; i++ {
		idx := (l.head - 1 - i + l.cap) % l.cap
		out = append(out, l.items[idx])
	}
	return out
}

func (l *eventLog) Clear() {
	l.mu.Lock()
	l.head = 0
	l.count = 0
	cb := l.onChange
	l.mu.Unlock()
	if cb != nil {
		cb()
	}
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	count := 0
	for idx := range s {
		if count == maxRunes {
			return s[:idx] + "..."
		}
		count++
	}
	return s
}
