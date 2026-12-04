package guard

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestValidateArguments(t *testing.T) {
	schema := json.RawMessage(`{
		"type": "object",
		"properties": {
			"path": {"type": "string", "minLength": 1},
			"mode": {"type": "string", "enum": ["read", "write"]},
			"limit": {"type": "integer", "minimum": 1, "maximum": 100},
			"tags": {"type": "array", "items": {"type": "string"}}
		},
		"required": ["path", "mode"],
		"additionalProperties": false
	}`)

	if err := ValidateArguments(schema, json.RawMessage(`{"path":"/tmp/a","mode":"read","limit":10,"tags":["x"]}`)); err != nil {
		t.Fatalf("expected valid args to pass, got: %v", err)
	}
	if err := ValidateArguments(schema, json.RawMessage(`{"mode":"read"}`)); err == nil || !strings.Contains(err.Error(), `missing required property "path"`) {
		t.Fatalf("expected missing required property error, got: %v", err)
	}
	if err := ValidateArguments(schema, json.RawMessage(`{"path":"/tmp/a","mode":"delete"}`)); err == nil || !strings.Contains(err.Error(), "enum") {
		t.Fatalf("expected enum error, got: %v", err)
	}
	if err := ValidateArguments(schema, json.RawMessage(`{"path":"/tmp/a","mode":"read","limit":3.5}`)); err == nil || !strings.Contains(err.Error(), "integer") {
		t.Fatalf("expected integer type error, got: %v", err)
	}
	if err := ValidateArguments(schema, json.RawMessage(`{"path":"/tmp/a","mode":"read","limit":101}`)); err == nil || !strings.Contains(err.Error(), "maximum") {
		t.Fatalf("expected maximum error, got: %v", err)
	}
	if err := ValidateArguments(schema, json.RawMessage(`{"path":"/tmp/a","mode":"read","extra":true}`)); err == nil || !strings.Contains(err.Error(), "additional property") {
		t.Fatalf("expected additionalProperties error, got: %v", err)
	}
	if err := ValidateArguments(schema, json.RawMessage(`{"path":"/tmp/a","mode":"read","tags":[123]}`)); err == nil || !strings.Contains(err.Error(), "$.tags[0]") {
		t.Fatalf("expected array item type error, got: %v", err)
	}
}

func TestOutputGuardRedactionAndUTF8Spillover(t *testing.T) {
	spillDir := t.TempDir()
	// Construct a large text payload containing secrets and multi-byte Chinese text.
	secretBlock := "token=ghp_1234567890abcdefghijklmnop key=sk-ant-1234567890abcdefghijklmno\n" +
		"-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtest\n-----END RSA PRIVATE KEY-----\n" +
		"Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig\n"
	bigChinese := strings.Repeat("中文日志输出内容测试", 500)
	fullText := secretBlock + bigChinese

	raw, _ := json.Marshal(map[string]any{
		"content": []map[string]any{
			{"type": "text", "text": fullText},
		},
		"isError": false,
	})

	rep := ProcessOutput(raw, OutputOptions{
		RedactSecrets:  true,
		MaxResultBytes: 1024,
		SpillDir:       spillDir,
		Server:         "demo",
		Tool:           "read_log",
	})

	if rep.Redactions < 4 {
		t.Fatalf("expected at least 4 secret redactions, got %d", rep.Redactions)
	}
	if !rep.Spilled || rep.SpillPath == "" {
		t.Fatalf("expected output to spill to disk, got %+v", rep)
	}
	if !utf8.Valid(rep.Result) {
		t.Fatalf("spilled preview produced invalid UTF-8")
	}
	resStr := string(rep.Result)
	for _, leaked := range []string{"ghp_1234567890", "sk-ant-1234567890", "MIIEowIBAAKCAQEAtest", "eyJhbGciOiJIUzI1NiIs"} {
		if strings.Contains(resStr, leaked) {
			t.Fatalf("preview leaked secret %q: %s", leaked, resStr)
		}
	}

	// Verify spill file on disk is ALSO redacted and contains full Chinese body.
	spilledBytes, err := os.ReadFile(rep.SpillPath)
	if err != nil {
		t.Fatalf("read spill file: %v", err)
	}
	spilledStr := string(spilledBytes)
	if strings.Contains(spilledStr, "ghp_1234567890") || strings.Contains(spilledStr, "MIIEowIBAAKCAQEAtest") {
		t.Fatalf("spill file leaked unredacted secret")
	}
	if !strings.Contains(spilledStr, "[REDACTED:GITHUB_TOKEN]") || !strings.Contains(spilledStr, "[REDACTED:PRIVATE_KEY]") {
		t.Fatalf("spill file missing redaction markers")
	}
	if !strings.Contains(spilledStr, "中文日志输出内容测试") {
		t.Fatalf("spill file missing original content")
	}
}

func TestValidateNullableAndNoHTMLEscapeAndStructuredSpill(t *testing.T) {
	schema := json.RawMessage(`{
		"type": "object",
		"properties": {
			"note": {"type": "string", "nullable": true}
		}
	}`)
	if err := ValidateArguments(schema, json.RawMessage(`{"note": null}`)); err != nil {
		t.Fatalf("expected nullable:true to accept null, got: %v", err)
	}

	// Secret redaction must not HTML-escape <, >, & in output.
	raw, _ := json.Marshal(map[string]any{
		"content": []map[string]any{
			{"type": "text", "text": "<tag attr=\"a&b\"> token=glpat-1234567890abcdefghij"},
		},
	})
	rep := ProcessOutput(raw, OutputOptions{RedactSecrets: true, MaxResultBytes: 0})
	if rep.Redactions != 1 {
		t.Fatalf("expected 1 gitlab token redaction, got %d", rep.Redactions)
	}
	if !strings.Contains(string(rep.Result), `<tag attr=\"a&b\">`) {
		t.Fatalf("redaction corrupted HTML characters: %s", rep.Result)
	}

	// Extra top-level structuredContent must spill as .json without dropping data.
	structuredRaw, _ := json.Marshal(map[string]any{
		"content":           []map[string]any{{"type": "text", "text": "summary"}},
		"structuredContent": map[string]any{"items": strings.Repeat("x", 800)},
	})
	sRep := ProcessOutput(structuredRaw, OutputOptions{
		RedactSecrets:  true,
		MaxResultBytes: 256,
		SpillDir:       t.TempDir(),
		Server:         "demo",
		Tool:           "query",
	})
	if !sRep.Spilled || !strings.HasSuffix(sRep.SpillPath, ".json") {
		t.Fatalf("expected structuredContent spill to .json, got %+v", sRep)
	}
}

func TestValidateLocalRefAndCombinators(t *testing.T) {
	schema := json.RawMessage(`{
		"$defs": {
			"NonEmptyStr": {"type": "string", "minLength": 1}
		},
		"type": "object",
		"properties": {
			"y": {"$ref": "#/$defs/NonEmptyStr"},
			"choice": {
				"anyOf": [
					{"type": "string"},
					{"type": "integer"}
				]
			}
		},
		"required": ["y"]
	}`)

	if err := ValidateArguments(schema, json.RawMessage(`{"y":"ok","choice":42}`)); err != nil {
		t.Fatalf("expected valid ref+anyOf to pass, got: %v", err)
	}
	if err := ValidateArguments(schema, json.RawMessage(`{"y":123}`)); err == nil || !strings.Contains(err.Error(), "$.y") {
		t.Fatalf("expected local $ref type error on $.y, got: %v", err)
	}
	if err := ValidateArguments(schema, json.RawMessage(`{"y":"ok","choice":true}`)); err == nil || !strings.Contains(err.Error(), "anyOf") {
		t.Fatalf("expected anyOf error on $.choice, got: %v", err)
	}
}

func TestValidatePatternPropertiesWithAdditionalPropertiesFalse(t *testing.T) {
	schema := json.RawMessage(`{
		"type": "object",
		"properties": {
			"x": {"type": "integer"}
		},
		"patternProperties": {
			"^extra_": {"type": "string"}
		},
		"additionalProperties": false
	}`)

	if err := ValidateArguments(schema, json.RawMessage(`{"x":1,"extra_a":"ok"}`)); err != nil {
		t.Fatalf("expected valid patternProperties to pass, got: %v", err)
	}
	if err := ValidateArguments(schema, json.RawMessage(`{"x":1,"extra_a":123}`)); err == nil || !strings.Contains(err.Error(), "$.extra_a") {
		t.Fatalf("expected patternProperties type error on $.extra_a, got: %v", err)
	}
	if err := ValidateArguments(schema, json.RawMessage(`{"x":1,"zzz":"unexpected"}`)); err == nil || !strings.Contains(err.Error(), `unexpected additional property "zzz"`) {
		t.Fatalf("expected additionalProperties:false to reject unmatched key zzz, got: %v", err)
	}
}

func TestLoopDetector(t *testing.T) {
	ld := NewLoopDetector()
	args1 := json.RawMessage(`{"a":1,"b":2}`)
	args2 := json.RawMessage(`{"b":2,"a":1}`) // same canonical JSON

	if err := ld.Check("s", "t", args1, 3, time.Second); err != nil {
		t.Fatalf("call 1 should pass: %v", err)
	}
	if err := ld.Check("s", "t", args2, 3, time.Second); err != nil {
		t.Fatalf("call 2 should pass: %v", err)
	}
	if err := ld.Check("s", "t", args1, 3, time.Second); err == nil || !strings.Contains(err.Error(), "loop detected") {
		t.Fatalf("call 3 should trigger loop detector, got: %v", err)
	}
}

func TestValidateBooleanSubSchemas(t *testing.T) {
	schema := json.RawMessage(`{
		"type": "object",
		"properties": {
			"forbidden": false,
			"list": {"type": "array", "items": false}
		},
		"patternProperties": {
			"^secret_": false
		}
	}`)
	if err := ValidateArguments(schema, json.RawMessage(`{"list":[]}`)); err != nil {
		t.Fatalf("expected empty list to pass, got: %v", err)
	}
	if err := ValidateArguments(schema, json.RawMessage(`{"forbidden":1}`)); err == nil || !strings.Contains(err.Error(), "disallowed") {
		t.Fatalf("expected properties:false to reject, got: %v", err)
	}
	if err := ValidateArguments(schema, json.RawMessage(`{"secret_key":"x"}`)); err == nil || !strings.Contains(err.Error(), "disallowed") {
		t.Fatalf("expected patternProperties:false to reject, got: %v", err)
	}
	if err := ValidateArguments(schema, json.RawMessage(`{"list":[1]}`)); err == nil || !strings.Contains(err.Error(), "disallowed") {
		t.Fatalf("expected items:false to reject non-empty array, got: %v", err)
	}
}

func TestValidateArgumentsRejectsTrailingGarbage(t *testing.T) {
	schema := json.RawMessage(`{"type":"object"}`)
	if err := ValidateArguments(schema, json.RawMessage(`{"a":1} trailing`)); err == nil {
		t.Fatalf("expected trailing garbage after JSON object to fail validation")
	}
}
