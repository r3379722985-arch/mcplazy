package guard

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const (
	maxSpillFiles  = 100
	maxSpillMaxAge = 24 * time.Hour
)

type secretRule struct {
	hint        string // fast pre-check substring (case-sensitive unless foldHint is true)
	foldHint    bool
	re          *regexp.Regexp
	replacement string
}

var secretRules = []secretRule{
	{
		hint:        "PRIVATE KEY",
		re:          regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----`),
		replacement: "[REDACTED:PRIVATE_KEY]",
	},
	{
		hint:        "sk-ant-",
		re:          regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_-]{20,}\b`),
		replacement: "[REDACTED:ANTHROPIC_KEY]",
	},
	{
		hint:        "sk-",
		re:          regexp.MustCompile(`\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b`),
		replacement: "[REDACTED:API_KEY]",
	},
	{
		hint:        "gh",
		re:          regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b`),
		replacement: "[REDACTED:GITHUB_TOKEN]",
	},
	{
		hint:        "github_pat_",
		re:          regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{20,}\b`),
		replacement: "[REDACTED:GITHUB_TOKEN]",
	},
	{
		hint:        "glpat-",
		re:          regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{20,}\b`),
		replacement: "[REDACTED:GITLAB_TOKEN]",
	},
	{
		hint:        "AKIA",
		re:          regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
		replacement: "[REDACTED:AWS_ACCESS_KEY]",
	},
	{
		hint:        "AIza",
		re:          regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`),
		replacement: "[REDACTED:GOOGLE_API_KEY]",
	},
	{
		hint:        "xox",
		re:          regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`),
		replacement: "[REDACTED:SLACK_TOKEN]",
	},
	{
		hint:        "bearer",
		foldHint:    true,
		re:          regexp.MustCompile(`(?i)\b(Bearer[ \t]+)[A-Za-z0-9._\-+/=]{20,}`),
		replacement: "${1}[REDACTED:BEARER_TOKEN]",
	},
}

// Stats holds cumulative runtime counters for schema validation and output protection.
type Stats struct {
	ValidationRejects int64 `json:"validation_rejects"`
	LoopBlocks        int64 `json:"loop_blocks"`
	Redactions        int64 `json:"secret_redactions"`
	Spills            int64 `json:"output_spills"`
	BytesSpilled      int64 `json:"bytes_spilled"`
}

// Tracker records thread-safe guard metrics across requests.
type Tracker struct {
	validationRejects atomic.Int64
	loopBlocks        atomic.Int64
	redactions        atomic.Int64
	spills            atomic.Int64
	bytesSpilled      atomic.Int64
}

func (t *Tracker) RecordValidationReject() { t.validationRejects.Add(1) }
func (t *Tracker) RecordLoopBlock()        { t.loopBlocks.Add(1) }
func (t *Tracker) RecordRedactions(n int) {
	if n > 0 {
		t.redactions.Add(int64(n))
	}
}
func (t *Tracker) RecordSpill(origBytes int) {
	t.spills.Add(1)
	if origBytes > 0 {
		t.bytesSpilled.Add(int64(origBytes))
	}
}

// Snapshot returns a copy of current guard counters.
func (t *Tracker) Snapshot() Stats {
	return Stats{
		ValidationRejects: t.validationRejects.Load(),
		LoopBlocks:        t.loopBlocks.Load(),
		Redactions:        t.redactions.Load(),
		Spills:            t.spills.Load(),
		BytesSpilled:      t.bytesSpilled.Load(),
	}
}

// OutputOptions controls secret redaction and large-payload spillover.
type OutputOptions struct {
	RedactSecrets  bool
	MaxResultBytes int // <= 0 disables spillover
	SpillDir       string
	Server         string
	Tool           string
}

// OutputReport returns the processed MCP tools/call result and actions taken.
type OutputReport struct {
	Result        json.RawMessage
	Redactions    int
	Spilled       bool
	SpillPath     string
	OriginalBytes int
}

func marshalNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// RedactString replaces high-confidence secret patterns in a plain string.
func RedactString(s string) (string, int) {
	if len(s) < 16 {
		return s, 0
	}
	total := 0
	out := s
	var lowerOut string
	for _, rule := range secretRules {
		if rule.hint != "" {
			if rule.foldHint {
				if lowerOut == "" {
					lowerOut = strings.ToLower(out)
				}
				if !strings.Contains(lowerOut, rule.hint) {
					continue
				}
			} else if !strings.Contains(out, rule.hint) {
				continue
			}
		}
		matches := rule.re.FindAllStringIndex(out, -1)
		if len(matches) == 0 {
			continue
		}
		total += len(matches)
		out = rule.re.ReplaceAllString(out, rule.replacement)
		lowerOut = ""
	}
	return out, total
}

func redactJSONValue(v any) (any, int) {
	switch x := v.(type) {
	case string:
		return RedactString(x)
	case []any:
		total := 0
		for i, item := range x {
			nv, n := redactJSONValue(item)
			if n > 0 {
				x[i] = nv
				total += n
			}
		}
		return x, total
	case map[string]any:
		total := 0
		for k, val := range x {
			nv, n := redactJSONValue(val)
			if n > 0 {
				x[k] = nv
				total += n
			}
		}
		return x, total
	default:
		return v, 0
	}
}

// RedactJSON redacts high-confidence secret values inside JSON string nodes without breaking JSON syntax.
func RedactJSON(raw json.RawMessage) (json.RawMessage, int) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return raw, 0
	}
	decoded, err := decodeWithNumber(raw)
	if err != nil {
		return raw, 0
	}
	redacted, count := redactJSONValue(decoded)
	if count == 0 {
		return raw, 0
	}
	reencoded, err := marshalNoEscape(redacted)
	if err != nil {
		return raw, 0
	}
	return reencoded, count
}

// ProcessOutput applies secret redaction (JSON-aware, no HTML escaping) and spills oversized payloads to disk.
func ProcessOutput(raw json.RawMessage, opts OutputOptions) OutputReport {
	current := raw
	rep := OutputReport{
		Result:        raw,
		OriginalBytes: len(raw),
	}

	if opts.RedactSecrets && len(bytes.TrimSpace(current)) > 0 {
		if decoded, err := decodeWithNumber(current); err == nil {
			redacted, count := redactJSONValue(decoded)
			if count > 0 {
				if reencoded, mErr := marshalNoEscape(redacted); mErr == nil {
					current = reencoded
					rep.Result = current
					rep.Redactions = count
				}
			}
		}
	}

	if opts.MaxResultBytes <= 0 || len(current) <= opts.MaxResultBytes {
		return rep
	}

	// Spill oversized (already redacted) output to disk and return a compact preview.
	spillBody, ext, isErr := extractSpillPayload(current)
	spillPath, writeErr := writeSpillFile(opts.SpillDir, opts.Server, opts.Tool, ext, spillBody)

	headCap := opts.MaxResultBytes / 3
	if headCap > 2048 {
		headCap = 2048
	}
	if headCap < 128 {
		headCap = 128
	}
	tailCap := opts.MaxResultBytes / 6
	if tailCap > 1024 {
		tailCap = 1024
	}
	if tailCap < 64 {
		tailCap = 64
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "[mcplazy output guard] Tool output exceeded %d bytes (%d bytes total).", opts.MaxResultBytes, len(current))
	if rep.Redactions > 0 {
		fmt.Fprintf(&sb, " Redacted %d secret(s).", rep.Redactions)
	}
	if writeErr != nil {
		fmt.Fprintf(&sb, " Failed to save spill file: %v.", writeErr)
	} else {
		fmt.Fprintf(&sb, " Full output saved to: %s", spillPath)
	}

	if len(spillBody) <= headCap+tailCap {
		sb.WriteString("\n\n--- PREVIEW ---\n")
		sb.WriteString(spillBody)
	} else {
		sb.WriteString("\n\n--- HEAD PREVIEW ---\n")
		sb.WriteString(utf8Head(spillBody, headCap))
		sb.WriteString("\n\n--- TAIL PREVIEW ---\n")
		sb.WriteString(utf8Tail(spillBody, tailCap))
	}

	compact, err := marshalNoEscape(map[string]any{
		"content": []map[string]any{
			{
				"type": "text",
				"text": sb.String(),
			},
		},
		"isError": isErr,
	})
	if err == nil {
		rep.Result = compact
		rep.Spilled = true
		rep.SpillPath = spillPath
	}
	return rep
}

func extractSpillPayload(raw json.RawMessage) (body string, ext string, isError bool) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return string(raw), ".json", false
	}
	if rawErr, ok := top["isError"]; ok {
		_ = json.Unmarshal(rawErr, &isError)
	}
	// Preserve structuredContent or any extra top-level fields by spilling raw JSON.
	for k := range top {
		if k != "content" && k != "isError" {
			return string(raw), ".json", isError
		}
	}

	var blocks []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	if err := json.Unmarshal(top["content"], &blocks); err == nil && len(blocks) > 0 {
		parts := make([]string, 0, len(blocks))
		for _, block := range blocks {
			if block.Type != "text" {
				return string(raw), ".json", isError
			}
			parts = append(parts, block.Text)
		}
		return strings.Join(parts, "\n"), ".txt", isError
	}
	return string(raw), ".json", isError
}

func writeSpillFile(spillDir, server, tool, ext, body string) (string, error) {
	if spillDir == "" {
		spillDir = filepath.Join(os.TempDir(), "mcplazy-spill")
	}
	if err := os.MkdirAll(spillDir, 0o700); err != nil {
		return "", err
	}
	pruneOldSpillFiles(spillDir)

	prefix := fmt.Sprintf("mcplazy-%s-%s-*%s", sanitizeFileToken(server), sanitizeFileToken(tool), ext)
	f, err := os.CreateTemp(spillDir, prefix)
	if err != nil {
		return "", err
	}
	p := f.Name()
	_ = os.Chmod(p, 0o600)
	if _, err := f.WriteString(body); err != nil {
		_ = f.Close()
		_ = os.Remove(p)
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(p)
		return "", err
	}
	return p, nil
}

func pruneOldSpillFiles(spillDir string) {
	entries, err := os.ReadDir(spillDir)
	if err != nil {
		return
	}
	type spillEntry struct {
		path    string
		modTime time.Time
	}
	now := time.Now()
	var kept []spillEntry
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), "mcplazy-") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		fullPath := filepath.Join(spillDir, e.Name())
		if now.Sub(info.ModTime()) > maxSpillMaxAge {
			_ = os.Remove(fullPath)
			continue
		}
		kept = append(kept, spillEntry{path: fullPath, modTime: info.ModTime()})
	}
	if len(kept) < maxSpillFiles {
		return
	}
	sort.Slice(kept, func(i, j int) bool {
		return kept[i].modTime.Before(kept[j].modTime)
	})
	excess := len(kept) - (maxSpillFiles - 1)
	for i := 0; i < excess; i++ {
		_ = os.Remove(kept[i].path)
	}
}

func sanitizeFileToken(s string) string {
	if s == "" {
		return "unknown"
	}
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
		if b.Len() >= 32 {
			break
		}
	}
	if b.Len() == 0 {
		return "unknown"
	}
	return b.String()
}

func utf8Head(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func utf8Tail(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	start := len(s) - maxBytes
	for start < len(s) && !utf8.RuneStart(s[start]) {
		start++
	}
	return s[start:]
}
