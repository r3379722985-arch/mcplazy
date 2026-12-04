package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadDefaultsValidationAndLaunchSpec(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	content := `{
		"idleTimeout": "2m",
		"callTimeout": 45,
		"startupTimeout": null,
		"maxRunningServers": 3,
		"circuitThreshold": 5,
		"circuitCooldown": "15s",
		"validateArgs": false,
		"maxResultBytes": 16384,
		"mcpServers": {
			"demo": {
				"command": "echo",
				"args": ["hi"],
				"allowTools": ["read_*", "list_*"],
				"denyTools": ["read_secret"],
				"keepWarm": true,
				"maxConcurrent": 2
			}
		}
	}`
	if err := os.WriteFile(cfgPath, []byte(content), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.MaxRunningServers != 3 || cfg.CircuitThreshold != 5 || cfg.MaxResultBytes != 16384 {
		t.Fatalf("unexpected v0.4 limits: %+v", cfg)
	}
	if cfg.Servers["demo"].ValidateArgsEnabled() || !cfg.Servers["demo"].RedactSecretsEnabled() {
		t.Fatalf("unexpected guard inheritance: validate=%v redact=%v", cfg.Servers["demo"].ValidateArgsEnabled(), cfg.Servers["demo"].RedactSecretsEnabled())
	}
	if cfg.IdleTimeout.Duration != 2*time.Minute {
		t.Fatalf("expected 2m idleTimeout, got %v", cfg.IdleTimeout.Duration)
	}
	if cfg.StartupTimeout.Duration != DefaultStartupTimeout {
		t.Fatalf("expected default startupTimeout for null, got %v", cfg.StartupTimeout.Duration)
	}
	if cfg.CallTimeout.Duration != 45*time.Second {
		t.Fatalf("expected 45s callTimeout, got %v", cfg.CallTimeout.Duration)
	}
	demo := cfg.Servers["demo"]
	if !demo.KeepWarm || demo.MaxConcurrent != 2 {
		t.Fatalf("expected keepWarm=true & maxConcurrent=2, got %+v", demo)
	}
	if demo.IdleTimeout.Duration != 2*time.Minute {
		t.Fatalf("expected inherited server idleTimeout 2m, got %v", demo.IdleTimeout.Duration)
	}
	expectedCache := filepath.Join(dir, "tools_cache.json")
	if cfg.CachePath != expectedCache {
		t.Fatalf("expected cachePath %q, got %q", expectedCache, cfg.CachePath)
	}

	if !demo.IsToolAllowed("read_file") {
		t.Fatalf("expected read_file to be allowed")
	}
	if demo.IsToolAllowed("read_secret") {
		t.Fatalf("expected denyTools to override allowTools for read_secret")
	}
	if demo.IsToolAllowed("write_file") {
		t.Fatalf("expected write_file to be rejected by allowTools")
	}

	same := demo
	same.KeepWarm = false
	same.DenyTools = nil
	if !demo.SameLaunchSpec(same) {
		t.Fatalf("expected SameLaunchSpec true when only policy/keepWarm changed")
	}
	diff := demo
	diff.Args = []string{"bye"}
	if demo.SameLaunchSpec(diff) {
		t.Fatalf("expected SameLaunchSpec false when args changed")
	}
}

func TestValidateRejectsBadGlobAndCheckDetectsMissingCommand(t *testing.T) {
	bad := &Config{
		Servers: map[string]ServerConfig{
			"bad": {
				Command:   "echo",
				DenyTools: []string{"[unclosed"},
			},
		},
	}
	bad.ApplyDefaults("")
	if err := bad.Validate(); err == nil {
		t.Fatalf("expected invalid glob pattern to fail validation")
	}

	cfg := &Config{
		Servers: map[string]ServerConfig{
			"ok": {
				Command: os.Args[0],
				Dir:     t.TempDir(),
			},
			"missing": {
				Command: "mcplazy_definitely_nonexistent_binary_xyz",
			},
		},
	}
	cfg.ApplyDefaults("")
	results := cfg.Check()
	if len(results) != 2 {
		t.Fatalf("expected 2 check results, got %d", len(results))
	}
	var okSeen, missingSeen bool
	for _, r := range results {
		if r.Server == "ok" && r.OK {
			okSeen = true
		}
		if r.Server == "missing" && !r.OK {
			missingSeen = true
		}
	}
	if !okSeen || !missingSeen {
		t.Fatalf("unexpected check results: %+v", results)
	}
}

func TestEnvInterpolationAndInheritEnv(t *testing.T) {
	t.Setenv("MCPLAZY_TEST_TOKEN", "secret_val")
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	content := `{
		"loopThreshold": 4,
		"mcpServers": {
			"demo": {
				"command": "echo",
				"args": ["${MCPLAZY_TEST_TOKEN}", "${MCPLAZY_UNSET_VAR:-fallback}"],
				"env": {"TOK": "${MCPLAZY_TEST_TOKEN}"},
				"inheritEnv": false
			}
		}
	}`
	if err := os.WriteFile(cfgPath, []byte(content), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.LoopThreshold != 4 || cfg.LoopWindow.Duration != DefaultLoopWindow {
		t.Fatalf("unexpected loop config: threshold=%d window=%v", cfg.LoopThreshold, cfg.LoopWindow.Duration)
	}
	demo := cfg.Servers["demo"]
	if demo.InheritEnvEnabled() {
		t.Fatalf("expected inheritEnv=false")
	}
	if len(demo.Args) != 2 || demo.Args[0] != "secret_val" || demo.Args[1] != "fallback" {
		t.Fatalf("unexpected expanded args: %+v", demo.Args)
	}
	if demo.Env["TOK"] != "secret_val" {
		t.Fatalf("unexpected expanded env: %+v", demo.Env)
	}
}

func TestRemoteHTTPServerConfigAndValidation(t *testing.T) {
	t.Setenv("REMOTE_TOK", "tok_abc")
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	content := `{
		"mcpServers": {
			"remote": {
				"url": "https://mcp.example.com/mcp",
				"headers": {"Authorization": "Bearer ${REMOTE_TOK}"}
			}
		}
	}`
	if err := os.WriteFile(cfgPath, []byte(content), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load remote config: %v", err)
	}
	rem := cfg.Servers["remote"]
	if !rem.IsRemote() || rem.Transport() != "http" {
		t.Fatalf("expected remote http server, got %+v", rem)
	}
	if rem.Headers["Authorization"] != "Bearer tok_abc" {
		t.Fatalf("expected expanded auth header, got %+v", rem.Headers)
	}
	results := cfg.Check()
	if len(results) != 1 || !results[0].OK || results[0].Path != "https://mcp.example.com/mcp" {
		t.Fatalf("unexpected remote check result: %+v", results)
	}

	// Both command and url must fail validation.
	both := &Config{
		Servers: map[string]ServerConfig{
			"bad": {Command: "echo", URL: "https://mcp.example.com/mcp"},
		},
	}
	both.ApplyDefaults("")
	if err := both.Validate(); err == nil {
		t.Fatalf("expected error when both command and url are set")
	}
}

func TestRelativeServerDirAndReservedWildcardName(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	content := `{
		"mcpServers": {
			"local": {
				"command": "echo",
				"dir": "sub/work"
			}
		}
	}`
	if err := os.WriteFile(cfgPath, []byte(content), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	wantDir := filepath.Join(dir, "sub", "work")
	if cfg.Servers["local"].Dir != wantDir {
		t.Fatalf("expected relative dir resolved to %q, got %q", wantDir, cfg.Servers["local"].Dir)
	}

	wild := &Config{
		Servers: map[string]ServerConfig{
			"*": {Command: "echo"},
		},
	}
	wild.ApplyDefaults("")
	if err := wild.Validate(); err == nil {
		t.Fatalf("expected reserved server name * to fail validation")
	}
}

func TestLoadRawSaveAtomicPreservesEnvPlaceholdersAndImportFormats(t *testing.T) {
	t.Setenv("MY_SECRET_TOKEN", "expanded_value")
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	orig := `{
		"mcpServers": {
			"alpha": {
				"command": "echo",
				"env": {"TOK": "${MY_SECRET_TOKEN}"}
			}
		}
	}`
	if err := os.WriteFile(cfgPath, []byte(orig), 0o644); err != nil {
		t.Fatalf("write orig: %v", err)
	}
	raw, err := LoadRaw(cfgPath)
	if err != nil {
		t.Fatalf("LoadRaw: %v", err)
	}
	if raw.Servers["alpha"].Env["TOK"] != "${MY_SECRET_TOKEN}" {
		t.Fatalf("LoadRaw expanded env unexpectedly: %q", raw.Servers["alpha"].Env["TOK"])
	}
	raw.Servers["beta"] = ServerConfig{URL: "https://example.com/mcp"}
	if err := SaveAtomic(cfgPath, raw); err != nil {
		t.Fatalf("SaveAtomic: %v", err)
	}
	savedBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read saved: %v", err)
	}
	if len(savedBytes) == 0 {
		t.Fatalf("empty saved config")
	}
	// Placeholder must remain intact on disk and no noisy "0s" durations written.
	savedStr := string(savedBytes)
	if !strings.Contains(savedStr, "${MY_SECRET_TOKEN}") {
		t.Fatalf("SaveAtomic clobbered env placeholder: %s", savedStr)
	}
	if strings.Contains(savedStr, `"0s"`) {
		t.Fatalf("SaveAtomic wrote noisy 0s durations: %s", savedStr)
	}

	// ParseImportJSON supports mcpServers, VS Code servers, and bare map.
	imp1, err := ParseImportJSON([]byte(`{"mcpServers":{"s1":{"command":"npx","args":["-y","pkg"]}}}`))
	if err != nil || imp1["s1"].Command != "npx" {
		t.Fatalf("ParseImportJSON mcpServers failed: %+v err=%v", imp1, err)
	}
	imp2, err := ParseImportJSON([]byte(`{"servers":{"s2":{"type":"http","url":"https://mcp.dev/mcp"}}}`))
	if err != nil || imp2["s2"].URL != "https://mcp.dev/mcp" {
		t.Fatalf("ParseImportJSON vscode servers failed: %+v err=%v", imp2, err)
	}
	imp3, err := ParseImportJSON([]byte(`{"s3":{"command":"node","cwd":"/tmp"}}`))
	if err != nil || imp3["s3"].Dir != "/tmp" {
		t.Fatalf("ParseImportJSON bare map failed: %+v err=%v", imp3, err)
	}
	imp4, err := ParseImportJSON([]byte(`{"s4":{"httpUrl":"https://cline.example/mcp"}}`))
	if err != nil || imp4["s4"].URL != "https://cline.example/mcp" {
		t.Fatalf("ParseImportJSON httpUrl alias failed: %+v err=%v", imp4, err)
	}
	if _, err := ParseImportJSON([]byte(`{"command":"npx"}`)); err == nil {
		t.Fatalf("expected error for unnamed single server object")
	}
}

