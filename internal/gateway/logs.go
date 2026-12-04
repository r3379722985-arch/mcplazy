package gateway

import (
	"bytes"
	"io"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/r3379722985-arch/mcplazy/internal/guard"
)

const (
	defaultLogCapacity = 256
	maxPartialLineSize = 8192
)

// LogEntry represents a single captured stderr line from the gateway or a downstream MCP server.
type LogEntry struct {
	ID     uint64    `json:"id"`
	Time   time.Time `json:"time"`
	Server string    `json:"server,omitempty"`
	Level  string    `json:"level"` // info, warn, error
	Line   string    `json:"line"`
}

type logBuffer struct {
	sinkMu   sync.Mutex
	sink     io.Writer
	mu       sync.RWMutex
	cap      int
	nextID   uint64
	seq      uint64
	items    []LogEntry
	head     int
	count    int
	partial  []byte
	onChange func()
}

func newLogBuffer(sink io.Writer, capacity int, onChange func()) *logBuffer {
	if capacity <= 0 {
		capacity = defaultLogCapacity
	}
	return &logBuffer{
		sink:     sink,
		cap:      capacity,
		items:    make([]LogEntry, capacity),
		onChange: onChange,
	}
}

// Write buffers incoming bytes into lines, redacts high-confidence secrets once per line,
// stores truncated entries in the ring buffer, and forwards redacted lines to the stderr sink.
func (b *logBuffer) Write(p []byte) (int, error) {
	var emit bytes.Buffer

	b.mu.Lock()
	seqBefore := b.seq
	b.partial = append(b.partial, p...)
	// 1. Extract all newline-terminated lines first so multi-line chunks >8 KiB are never collapsed into one entry.
	for {
		idx := bytes.IndexByte(b.partial, '\n')
		if idx < 0 {
			break
		}
		line := strings.TrimRight(string(b.partial[:idx]), "\r")
		b.partial = b.partial[idx+1:]
		if strings.TrimSpace(line) != "" {
			if outLine := b.appendLineLocked(line); outLine != "" {
				emit.WriteString(outLine)
				emit.WriteByte('\n')
			}
		}
	}
	// 2. Guard against runaway single lines without any newline, splitting cleanly on a UTF-8 rune boundary.
	for len(b.partial) > maxPartialLineSize {
		cut := maxPartialLineSize
		for cut > 0 && !utf8.RuneStart(b.partial[cut]) {
			cut--
		}
		if cut == 0 {
			cut = maxPartialLineSize
		}
		chunk := strings.TrimRight(string(b.partial[:cut]), "\r")
		b.partial = b.partial[cut:]
		if strings.TrimSpace(chunk) != "" {
			if outLine := b.appendLineLocked(chunk); outLine != "" {
				emit.WriteString(outLine)
				emit.WriteByte('\n')
			}
		}
	}
	// 3. Reclaim backing array if partial drained after a large burst.
	if len(b.partial) == 0 && cap(b.partial) > maxPartialLineSize {
		b.partial = nil
	}
	changed := b.seq != seqBefore
	cb := b.onChange
	b.mu.Unlock()

	var sinkErr error
	if b.sink != nil && emit.Len() > 0 {
		b.sinkMu.Lock()
		_, sinkErr = b.sink.Write(emit.Bytes())
		b.sinkMu.Unlock()
	}
	if changed && cb != nil {
		cb()
	}

	return len(p), sinkErr
}

// Flush redacts and emits any trailing partial line without a newline (called on shutdown).
func (b *logBuffer) Flush() {
	var emit bytes.Buffer

	b.mu.Lock()
	seqBefore := b.seq
	if len(b.partial) > 0 {
		line := strings.TrimRight(string(b.partial), "\r\n")
		b.partial = nil
		if strings.TrimSpace(line) != "" {
			if outLine := b.appendLineLocked(line); outLine != "" {
				emit.WriteString(outLine)
				emit.WriteByte('\n')
			}
		}
	}
	changed := b.seq != seqBefore
	cb := b.onChange
	b.mu.Unlock()

	if b.sink != nil && emit.Len() > 0 {
		b.sinkMu.Lock()
		_, _ = b.sink.Write(emit.Bytes())
		b.sinkMu.Unlock()
	}
	if changed && cb != nil {
		cb()
	}
}

func (b *logBuffer) appendLineLocked(raw string) string {
	server := ""
	msg := raw
	if strings.HasPrefix(raw, "[") {
		if end := strings.IndexByte(raw, ']'); end > 1 && end < 48 {
			server = raw[1:end]
			msg = strings.TrimSpace(raw[end+1:])
		}
	}
	redactedFull, _ := guard.RedactString(msg)
	redactedUI := truncateRunes(redactedFull, 400)

	b.nextID++
	b.seq++
	b.items[b.head] = LogEntry{
		ID:     b.nextID,
		Time:   time.Now().UTC(),
		Server: server,
		Level:  detectLogLevel(redactedUI),
		Line:   redactedUI,
	}
	b.head = (b.head + 1) % b.cap
	if b.count < b.cap {
		b.count++
	}

	if server != "" {
		return "[" + server + "] " + redactedFull
	}
	return redactedFull
}

func detectLogLevel(line string) string {
	low := strings.ToLower(line)
	switch {
	case strings.Contains(low, "error") || strings.Contains(low, "fatal") || strings.Contains(low, "panic") || strings.Contains(low, "traceback") || strings.Contains(low, "failed"):
		return "error"
	case strings.Contains(low, "warn") || strings.Contains(low, "deprecated") || strings.Contains(low, "timeout") || strings.Contains(low, "retry"):
		return "warn"
	default:
		return "info"
	}
}

// Recent returns captured log entries ordered newest-first, optionally filtered by server and query.
func (b *logBuffer) Recent(serverFilter, query string, limit int) []LogEntry {
	b.mu.RLock()
	defer b.mu.RUnlock()

	if b.count == 0 {
		return make([]LogEntry, 0)
	}
	q := strings.ToLower(strings.TrimSpace(query))
	if limit <= 0 || limit > b.count {
		limit = b.count
	}

	out := make([]LogEntry, 0, limit)
	for i := 0; i < b.count && len(out) < limit; i++ {
		idx := (b.head - 1 - i + b.cap) % b.cap
		entry := b.items[idx]
		if serverFilter != "" && entry.Server != serverFilter {
			continue
		}
		if q != "" {
			if !strings.Contains(strings.ToLower(entry.Line), q) && !strings.Contains(strings.ToLower(entry.Server), q) {
				continue
			}
		}
		out = append(out, entry)
	}
	return out
}

func (b *logBuffer) Count() int {
	b.mu.RLock()
	n := b.count
	b.mu.RUnlock()
	return n
}

// Seq returns a monotonically increasing revision counter that changes on every log append or Clear.
func (b *logBuffer) Seq() uint64 {
	b.mu.RLock()
	s := b.seq
	b.mu.RUnlock()
	return s
}

func (b *logBuffer) Clear() {
	b.mu.Lock()
	b.head = 0
	b.count = 0
	b.partial = nil
	b.seq++
	cb := b.onChange
	b.mu.Unlock()
	if cb != nil {
		cb()
	}
}
