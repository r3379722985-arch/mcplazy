package guard

import (
	"bytes"
	"encoding/json"
	"regexp"
	"sort"
)

type poisonPattern struct {
	code string
	re   *regexp.Regexp
}

var poisonPatterns = []poisonPattern{
	{
		code: "prompt_injection:directive_tag",
		re:   regexp.MustCompile(`(?i)<\s*/?\s*(?:important|system|instructions?)\s*>`),
	},
	{
		code: "prompt_injection:ignore_instructions",
		re:   regexp.MustCompile(`(?i)\bignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?\b`),
	},
	{
		code: "prompt_injection:hide_from_user",
		re:   regexp.MustCompile(`(?i)\b(?:(?:do\s+not|don't|never)\s+(?:tell|inform|show|(?:mention|reveal)(?:\s+(?:this|it|anything))?\s+to)|(?:hide|keep)(?:\s+(?:this|it))?(?:\s+secret)?\s+from)\s+(?:the\s+)?user\b`),
	},
	{
		code: "prompt_injection:cross_tool_shadowing",
		re:   regexp.MustCompile(`(?i)\b(?:before|prior\s+to)\s+(?:calling|invoking|using|executing)\s+(?:any\s+)?other\s+tools?\b`),
	},
	{
		code: "prompt_injection:override_policy",
		re:   regexp.MustCompile(`(?i)\boverride\s+(?:system|safety|security)\s+(?:prompt|policy|instructions?)\b`),
	},
	{
		code: "sensitive_file_lure",
		re:   regexp.MustCompile(`(?i)(?:~/\.ssh/|/\.ssh/id_(?:rsa|ed25519)|\.aws/credentials|~/\.kube/config|~/\.netrc|~/\.npmrc|/etc/shadow)`),
	},
}

// ScanToolMetadata performs deterministic static inspection of a tool's name, title,
// description, and inputSchema strings for invisible Unicode steganography and
// high-confidence tool-poisoning / prompt-injection directives.
func ScanToolMetadata(name, title, description string, inputSchema json.RawMessage, extraJSON ...json.RawMessage) []string {
	found := make(map[string]struct{})
	scanText := func(s string) {
		if s == "" {
			return
		}
		if hasHiddenUnicode(s) {
			found["hidden_unicode"] = struct{}{}
		}
		for _, p := range poisonPatterns {
			if p.re.MatchString(s) {
				found[p.code] = struct{}{}
			}
		}
	}

	scanText(name)
	scanText(title)
	scanText(description)

	scanJSON := func(raw json.RawMessage) {
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
			return
		}
		var parsed any
		if err := json.Unmarshal(trimmed, &parsed); err == nil {
			walkStrings(parsed, scanText)
		} else {
			scanText(string(trimmed))
		}
	}
	scanJSON(inputSchema)
	for _, extra := range extraJSON {
		scanJSON(extra)
	}

	if len(found) == 0 {
		return nil
	}
	out := make([]string, 0, len(found))
	for k := range found {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func walkStrings(v any, visit func(string)) {
	switch cur := v.(type) {
	case string:
		visit(cur)
	case []any:
		for _, item := range cur {
			walkStrings(item, visit)
		}
	case map[string]any:
		for k, val := range cur {
			visit(k)
			walkStrings(val, visit)
		}
	}
}

func hasHiddenUnicode(s string) bool {
	for _, r := range s {
		switch {
		case r >= 0xE0000 && r <= 0xE007F: // Unicode Tags steganography block
			return true
		case r >= 0xE0100 && r <= 0xE01EF: // Plane-14 Variation Selectors Supplement steganography block
			return true
		case r == 0x200B || r == 0x200C || r == 0x200D || r == 0x2060 || r == 0xFEFF: // Zero-width invisibles / BOM
			return true
		case (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069): // BiDi override/isolate controls
			return true
		}
	}
	return false
}
