package config

import (
	"os"
	"path/filepath"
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
