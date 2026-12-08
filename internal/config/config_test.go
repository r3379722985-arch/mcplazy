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

func TestConfigResourceQuotasValidationAndLaunchSpec(t *testing.T) {
	a := ServerConfig{Command: "node", MaxMemoryMB: 256, MaxProcesses: 8}
	b := ServerConfig{Command: "node", MaxMemoryMB: 512, MaxProcesses: 8}
	if a.SameLaunchSpec(b) {
		t.Fatalf("expected MaxMemoryMB change to invalidate SameLaunchSpec")
	}
	bad := &Config{
		Servers: map[string]ServerConfig{
			"demo": {Command: "node", MaxMemoryMB: -1},
		},
	}
	if err := bad.Validate(); err == nil {
		t.Fatalf("expected negative maxMemoryMB to fail validation")
	}
	badCPU := &Config{
		Servers: map[string]ServerConfig{
			"demo": {Command: "node", MaxCPUPercent: 101},
		},
	}
	if err := badCPU.Validate(); err == nil {
		t.Fatalf("expected maxCPUPercent > 100 to fail validation")
	}
}

func TestParseImportJSONPreservesSecurityAndQuotaFields(t *testing.T) {
	raw := []byte(`{
		"mcpServers": {
			"strict": {
				"command": "node",
				"args": ["srv.js"],
				"pinTools": true,
				"blockPoisonedTools": true,
				"blockSecretArgs": true,
				"maxMemoryMB": 256,
				"maxProcesses": 8
			}
		}
	}`)
	parsed, err := ParseImportJSON(raw)
	if err != nil {
		t.Fatalf("ParseImportJSON: %v", err)
	}
	sc, ok := parsed["strict"]
	if !ok {
		t.Fatalf("missing strict server")
	}
	if !sc.PinToolsEnabled() || !sc.BlockPoisonedToolsEnabled() || !sc.BlockSecretArgsEnabled() || sc.MaxMemoryMB != 256 || sc.MaxProcesses != 8 {
		t.Fatalf("expected security & quota fields preserved on import, got %+v", sc)
	}
}

func TestConfigV100AskToolsCacheToolsAndProfiles(t *testing.T) {
	sc := ServerConfig{
		Command:    "node",
		AllowTools: []string{"*"},
		DenyTools:  []string{"drop_*"},
		AskTools:   []string{"delete_*"},
		CacheTools: []string{"read_*", "list_*"},
	}
	if sc.IsToolAllowed("drop_db") {
		t.Fatalf("denyTools must take precedence")
	}
	if !sc.RequiresApproval("delete_file") || sc.RequiresApproval("read_file") {
		t.Fatalf("unexpected RequiresApproval behavior")
	}
	if !sc.IsToolCacheable("read_file") || sc.IsToolCacheable("delete_file") {
		t.Fatalf("unexpected IsToolCacheable behavior")
	}

	prof := ProfileConfig{
		Servers:    []string{"fs"},
		AllowTools: []string{"read_*"},
		DenyTools:  []string{"read_secret"},
		AskTools:   []string{"read_env"},
	}
	if !prof.AllowsServer("fs") || prof.AllowsServer("github") {
		t.Fatalf("unexpected profile server scoping")
	}
	if !prof.IsToolAllowed("read_file") || prof.IsToolAllowed("read_secret") || prof.IsToolAllowed("write_file") {
		t.Fatalf("unexpected profile tool scoping")
	}
	if !prof.RequiresApproval("read_env") {
		t.Fatalf("expected profile askTools match")
	}

	bad := &Config{
		Servers:  map[string]ServerConfig{"fs": {Command: "node", AskTools: []string{"["}}},
		Profiles: map[string]ProfileConfig{"ok": {Servers: []string{"fs"}}},
	}
	if err := bad.Validate(); err == nil {
		t.Fatalf("expected invalid askTools glob to fail validation")
	}
}

func TestLoadUnknownKeyTypoSuggestionsBOMAndWriteStarterConfig(t *testing.T) {
	dir := t.TempDir()

	// 1. UTF-8 BOM + $schema / _comment metadata keys must load cleanly.
	bomPath := filepath.Join(dir, "bom.json")
	bomBody := "\xEF\xBB\xBF" + `{
		"$schema": "https://example.com/mcplazy.schema.json",
		"_comment": "notepad UTF-8 BOM test",
		"mcpServers": {
			"demo": {
				"_note": "ok",
				"command": "echo"
			}
		}
	}`
	if err := os.WriteFile(bomPath, []byte(bomBody), 0o644); err != nil {
		t.Fatalf("write bom config: %v", err)
	}
	if _, err := Load(bomPath); err != nil {
		t.Fatalf("expected UTF-8 BOM + metadata keys to load cleanly, got %v", err)
	}

	// 2. Misspelled server key pinTool -> suggests pinTools.
	typoSrv := filepath.Join(dir, "typo_srv.json")
	_ = os.WriteFile(typoSrv, []byte(`{"mcpServers":{"demo":{"command":"echo","pinTool":true}}}`), 0o644)
	if _, err := Load(typoSrv); err == nil || !strings.Contains(err.Error(), `did you mean "pinTools"`) {
		t.Fatalf("expected pinTool typo suggestion, got %v", err)
	}

	// 3. Cross-client top-level key "servers" -> suggests "mcpServers".
	typoTop := filepath.Join(dir, "typo_top.json")
	_ = os.WriteFile(typoTop, []byte(`{"servers":{"demo":{"command":"echo"}}}`), 0o644)
	if _, err := Load(typoTop); err == nil || !strings.Contains(err.Error(), `did you mean "mcpServers"`) {
		t.Fatalf("expected servers -> mcpServers suggestion, got %v", err)
	}

	// 4. Misspelled profile key "allowTool" -> suggests "allowTools".
	typoProf := filepath.Join(dir, "typo_prof.json")
	_ = os.WriteFile(typoProf, []byte(`{"profiles":{"ro":{"allowTool":["read_*"]}},"mcpServers":{"demo":{"command":"echo"}}}`), 0o644)
	if _, err := Load(typoProf); err == nil || !strings.Contains(err.Error(), `did you mean "allowTools"`) {
		t.Fatalf("expected allowTool -> allowTools suggestion, got %v", err)
	}

	// 5. WriteStarterConfig creates a valid config that loads cleanly, and refuses to overwrite.
	starterPath := filepath.Join(dir, "starter", "config.json")
	if err := WriteStarterConfig(starterPath); err != nil {
		t.Fatalf("WriteStarterConfig: %v", err)
	}
	if _, err := Load(starterPath); err != nil {
		t.Fatalf("starter config failed Load(): %v", err)
	}
	if err := WriteStarterConfig(starterPath); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected WriteStarterConfig to refuse overwriting existing file, got %v", err)
	}

	// 6. Common alias hint ("cmd" -> "command") & UTF-8 BOM in ParseImportJSON.
	typoCmd := filepath.Join(dir, "typo_cmd.json")
	_ = os.WriteFile(typoCmd, []byte(`{"mcpServers":{"demo":{"cmd":"echo"}}}`), 0o644)
	if _, err := Load(typoCmd); err == nil || !strings.Contains(err.Error(), `did you mean "command"`) {
		t.Fatalf("expected cmd -> command suggestion, got %v", err)
	}
	bomImp, err := ParseImportJSON([]byte("\xEF\xBB\xBF" + `{"mcpServers":{"bom_srv":{"command":"echo"}}}`))
	if err != nil || bomImp["bom_srv"].Command != "echo" {
		t.Fatalf("expected ParseImportJSON to accept UTF-8 BOM, got %+v err=%v", bomImp, err)
	}
}
