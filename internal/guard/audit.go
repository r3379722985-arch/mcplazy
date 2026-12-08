package guard

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const auditGenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// AuditEntry is a single tamper-evident hash-chained JSONL audit record.
type AuditEntry struct {
	Seq         uint64 `json:"seq"`
	Time        string `json:"time"`
	PrevHash    string `json:"prev_hash"`
	Hash        string `json:"hash"`
	Kind        string `json:"kind"`
	Profile     string `json:"profile,omitempty"`
	Server      string `json:"server,omitempty"`
	Tool        string `json:"tool,omitempty"`
	ToolHash    string `json:"tool_hash,omitempty"`
	Status      string `json:"status"`
	DurationMs  int64  `json:"duration_ms"`
	Redactions  int    `json:"redactions,omitempty"`
	Cached      bool   `json:"cached,omitempty"`
	ArgsPreview string `json:"args_preview,omitempty"`
	Message     string `json:"message,omitempty"`
}

// AuditVerifyReport summarizes cryptographic verification of an audit JSONL file.
type AuditVerifyReport struct {
	Valid         bool   `json:"valid"`
	Entries       int    `json:"entries"`
	TipHash       string `json:"tip_hash"`
	CorruptedLine int    `json:"corrupted_line,omitempty"`
	Error         string `json:"error,omitempty"`
}

// AuditLogger appends SHA-256 hash-chained JSONL audit records to disk with 0600 permissions.
// AuditOptions configures optional audit log rotation.
type AuditOptions struct {
	MaxSizeBytes int64 // <= 0 disables size-based rotation
}

type AuditLogger struct {
	mu           sync.Mutex
	path         string
	maxSizeBytes int64
	seq          uint64
	prevHash     string
}

// NewAuditLogger initializes an AuditLogger for path without rotation, resuming from the existing chain tip if present.
func NewAuditLogger(logPath string) (*AuditLogger, error) {
	return NewAuditLoggerWithOptions(logPath, AuditOptions{})
}

// NewAuditLoggerWithOptions initializes an AuditLogger with optional size-based log rotation.
func NewAuditLoggerWithOptions(logPath string, opts AuditOptions) (*AuditLogger, error) {
	clean := strings.TrimSpace(logPath)
	if clean == "" {
		return nil, nil
	}
	l := &AuditLogger{
		path:         clean,
		maxSizeBytes: opts.MaxSizeBytes,
		prevHash:     auditGenesisHash,
	}
	if err := l.resumeChain(); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return l, nil
}

func (l *AuditLogger) resumeChain() error {
	rep, err := VerifyAuditLog(l.path)
	if err != nil {
		return err
	}
	if !rep.Valid {
		return fmt.Errorf("existing audit chain %q is corrupted at line %d: %s", l.path, rep.CorruptedLine, rep.Error)
	}
	l.seq = uint64(rep.Entries)
	l.prevHash = rep.TipHash
	return nil
}

// Append seals entry with the next sequence number and SHA-256 chain hash and appends it to disk.
func (l *AuditLogger) Append(entry AuditEntry) error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.maxSizeBytes > 0 {
		if info, statErr := os.Stat(l.path); statErr == nil && info.Size() >= l.maxSizeBytes {
			if rotErr := l.rotateLocked(); rotErr != nil {
				return rotErr
			}
		}
	}

	if entry.Time == "" {
		entry.Time = time.Now().UTC().Format(time.RFC3339Nano)
	}
	entry.Seq = l.seq + 1
	entry.PrevHash = l.prevHash
	entry.Hash = computeAuditHash(entry)

	lineBytes, err := marshalNoEscape(entry)
	if err != nil {
		return err
	}
	lineBytes = append(lineBytes, '\n')

	dir := filepath.Dir(l.path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	_, wErr := f.Write(lineBytes)
	cErr := f.Close()
	if wErr != nil {
		return wErr
	}
	if cErr != nil {
		return cErr
	}
	l.seq = entry.Seq
	l.prevHash = entry.Hash
	return nil
}

func computeAuditHash(e AuditEntry) string {
	payload := struct {
		Seq         uint64 `json:"seq"`
		Time        string `json:"time"`
		PrevHash    string `json:"prev_hash"`
		Kind        string `json:"kind"`
		Profile     string `json:"profile,omitempty"`
		Server      string `json:"server,omitempty"`
		Tool        string `json:"tool,omitempty"`
		ToolHash    string `json:"tool_hash,omitempty"`
		Status      string `json:"status"`
		DurationMs  int64  `json:"duration_ms"`
		Redactions  int    `json:"redactions,omitempty"`
		Cached      bool   `json:"cached,omitempty"`
		ArgsPreview string `json:"args_preview,omitempty"`
		Message     string `json:"message,omitempty"`
	}{
		Seq:         e.Seq,
		Time:        e.Time,
		PrevHash:    e.PrevHash,
		Kind:        e.Kind,
		Profile:     e.Profile,
		Server:      e.Server,
		Tool:        e.Tool,
		ToolHash:    e.ToolHash,
		Status:      e.Status,
		DurationMs:  e.DurationMs,
		Redactions:  e.Redactions,
		Cached:      e.Cached,
		ArgsPreview: e.ArgsPreview,
		Message:     e.Message,
	}
	b, _ := marshalNoEscape(payload)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// VerifyAuditLog validates every SHA-256 link and sequence number in a JSONL audit log.
func VerifyAuditLog(logPath string) (AuditVerifyReport, error) {
	f, err := os.Open(logPath)
	if err != nil {
		return AuditVerifyReport{Valid: false, Error: err.Error()}, err
	}
	defer f.Close()

	br := bufio.NewReaderSize(f, 64*1024)
	expectedPrev := auditGenesisHash
	var expectedSeq uint64 = 1
	lineNo := 0
	count := 0

	for {
		line, rErr := br.ReadBytes('\n')
		if len(line) > 0 {
			lineNo++
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) > 0 {
				var entry AuditEntry
				if uErr := json.Unmarshal(trimmed, &entry); uErr != nil {
					msg := fmt.Sprintf("line %d: malformed JSON: %v", lineNo, uErr)
					return AuditVerifyReport{Valid: false, Entries: count, TipHash: expectedPrev, CorruptedLine: lineNo, Error: msg}, nil
				}
				if entry.Seq != expectedSeq {
					msg := fmt.Sprintf("line %d: sequence mismatch (expected %d, got %d)", lineNo, expectedSeq, entry.Seq)
					return AuditVerifyReport{Valid: false, Entries: count, TipHash: expectedPrev, CorruptedLine: lineNo, Error: msg}, nil
				}
				if entry.PrevHash != expectedPrev {
					msg := fmt.Sprintf("line %d: prev_hash mismatch (chain broken)", lineNo)
					return AuditVerifyReport{Valid: false, Entries: count, TipHash: expectedPrev, CorruptedLine: lineNo, Error: msg}, nil
				}
				wantHash := computeAuditHash(entry)
				if entry.Hash != wantHash {
					msg := fmt.Sprintf("line %d: hash mismatch (entry tampered)", lineNo)
					return AuditVerifyReport{Valid: false, Entries: count, TipHash: expectedPrev, CorruptedLine: lineNo, Error: msg}, nil
				}
				expectedPrev = entry.Hash
				expectedSeq++
				count++
			}
		}
		if rErr != nil {
			if errors.Is(rErr, io.EOF) {
				break
			}
			return AuditVerifyReport{Valid: false, Entries: count, TipHash: expectedPrev, Error: rErr.Error()}, rErr
		}
	}

	return AuditVerifyReport{
		Valid:   true,
		Entries: count,
		TipHash: expectedPrev,
	}, nil
}

func (l *AuditLogger) rotateLocked() error {
	ext := filepath.Ext(l.path)
	stem := strings.TrimSuffix(l.path, ext)
	ts := time.Now().UTC().Format("20060102T150405.000000000Z")
	archivePath := fmt.Sprintf("%s-%s%s", stem, ts, ext)
	for suffix := 1; suffix < 1000; suffix++ {
		if _, err := os.Stat(archivePath); errors.Is(err, os.ErrNotExist) {
			break
		}
		archivePath = fmt.Sprintf("%s-%s-%d%s", stem, ts, suffix, ext)
	}
	if err := os.Rename(l.path, archivePath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("rotate audit log %q: %w", l.path, err)
	}
	// Reset chain state for the fresh file so both the archived segment and active file verify independently.
	l.seq = 0
	l.prevHash = auditGenesisHash
	return nil
}
