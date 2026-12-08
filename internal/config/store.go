package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// LoadRaw reads a config file without expanding ${VAR} placeholders or filling defaults,
// preserving user-authored environment expressions for safe read-modify-write persistence.
func LoadRaw(cfgPath string) (*Config, error) {
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", cfgPath, err)
	}
	data = stripUTF8BOM(data)
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config %q: %w", cfgPath, err)
	}
	if cfg.Servers == nil {
		cfg.Servers = make(map[string]ServerConfig)
	}
	return &cfg, nil
}

// Clone returns a deep copy of Config so defaults/validation can run without mutating raw fields.
func (c *Config) Clone() *Config {
	if c == nil {
		return nil
	}
	cp := *c
	if c.ValidateArgs != nil {
		v := *c.ValidateArgs
		cp.ValidateArgs = &v
	}
	if c.RedactSecrets != nil {
		v := *c.RedactSecrets
		cp.RedactSecrets = &v
	}
	if c.PinTools != nil {
		v := *c.PinTools
		cp.PinTools = &v
	}
	if c.BlockPoisonedTools != nil {
		v := *c.BlockPoisonedTools
		cp.BlockPoisonedTools = &v
	}
	if c.BlockSecretArgs != nil {
		v := *c.BlockSecretArgs
		cp.BlockSecretArgs = &v
	}
	if c.BlockPrivateNet != nil {
		v := *c.BlockPrivateNet
		cp.BlockPrivateNet = &v
	}
	if c.StripFields != nil {
		cp.StripFields = append([]string(nil), c.StripFields...)
	}
	if c.Profiles != nil {
		cp.Profiles = make(map[string]ProfileConfig, len(c.Profiles))
		for k, prof := range c.Profiles {
			pcp := prof
			if prof.Servers != nil {
				pcp.Servers = append([]string(nil), prof.Servers...)
			}
			if prof.AllowTools != nil {
				pcp.AllowTools = append([]string(nil), prof.AllowTools...)
			}
			if prof.DenyTools != nil {
				pcp.DenyTools = append([]string(nil), prof.DenyTools...)
			}
			if prof.AskTools != nil {
				pcp.AskTools = append([]string(nil), prof.AskTools...)
			}
			cp.Profiles[k] = pcp
		}
	}
	if c.Servers != nil {
		cp.Servers = make(map[string]ServerConfig, len(c.Servers))
		for k, srv := range c.Servers {
			cp.Servers[k] = srv.Clone()
		}
	}
	return &cp
}

// Clone returns a deep copy of ServerConfig.
func (s ServerConfig) Clone() ServerConfig {
	cp := s
	if s.Args != nil {
		cp.Args = append([]string(nil), s.Args...)
	}
	if s.Env != nil {
		cp.Env = make(map[string]string, len(s.Env))
		for k, v := range s.Env {
			cp.Env[k] = v
		}
	}
	if s.Headers != nil {
		cp.Headers = make(map[string]string, len(s.Headers))
		for k, v := range s.Headers {
			cp.Headers[k] = v
		}
	}
	if s.Tags != nil {
		cp.Tags = append([]string(nil), s.Tags...)
	}
	if s.AllowTools != nil {
		cp.AllowTools = append([]string(nil), s.AllowTools...)
	}
	if s.DenyTools != nil {
		cp.DenyTools = append([]string(nil), s.DenyTools...)
	}
	if s.AskTools != nil {
		cp.AskTools = append([]string(nil), s.AskTools...)
	}
	if s.CacheTools != nil {
		cp.CacheTools = append([]string(nil), s.CacheTools...)
	}
	if s.ValidateArgs != nil {
		v := *s.ValidateArgs
		cp.ValidateArgs = &v
	}
	if s.RedactSecrets != nil {
		v := *s.RedactSecrets
		cp.RedactSecrets = &v
	}
	if s.PinTools != nil {
		v := *s.PinTools
		cp.PinTools = &v
	}
	if s.BlockPoisonedTools != nil {
		v := *s.BlockPoisonedTools
		cp.BlockPoisonedTools = &v
	}
	if s.BlockSecretArgs != nil {
		v := *s.BlockSecretArgs
		cp.BlockSecretArgs = &v
	}
	if s.BlockPrivateNet != nil {
		v := *s.BlockPrivateNet
		cp.BlockPrivateNet = &v
	}
	if s.AllowedPaths != nil {
		cp.AllowedPaths = append([]string(nil), s.AllowedPaths...)
	}
	if s.StripFields != nil {
		cp.StripFields = append([]string(nil), s.StripFields...)
	}
	if s.InheritEnv != nil {
		v := *s.InheritEnv
		cp.InheritEnv = &v
	}
	return cp
}

// SaveAtomic validates a cloned expanded copy of raw and atomically persists raw to cfgPath.
func SaveAtomic(cfgPath string, raw *Config) error {
	if strings.TrimSpace(cfgPath) == "" {
		return errors.New("config: empty target path")
	}
	if raw == nil {
		return errors.New("config: nil config")
	}

	// Validate using an expanded clone so raw ${VAR} expressions remain intact on disk.
	checkCopy := raw.Clone()
	checkCopy.ApplyDefaults(filepath.Dir(cfgPath))
	if err := checkCopy.Validate(); err != nil {
		return err
	}

	cleanBytes, err := marshalCleanConfig(raw)
	if err != nil {
		return fmt.Errorf("encode config: %w", err)
	}

	dir := filepath.Dir(cfgPath)
	if dir == "" {
		dir = "."
	}
	if dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}

	const mode = os.FileMode(0o600)

	f, err := os.CreateTemp(dir, "config-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := f.Name()
	if _, err := f.Write(cleanBytes); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	_ = os.Chmod(tmpPath, mode)
	if err := os.Rename(tmpPath, cfgPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func marshalCleanConfig(raw *Config) ([]byte, error) {
	b, err := json.Marshal(raw)
	if err != nil {
		return nil, err
	}
	var obj map[string]any
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(&obj); err != nil {
		return nil, err
	}
	if v, ok := obj["cachePath"].(string); ok && v == "" {
		delete(obj, "cachePath")
	}
	durKeys := []string{"idleTimeout", "startupTimeout", "callTimeout", "reapInterval", "circuitCooldown", "loopWindow", "approvalTimeout", "cacheTTL"}
	for _, k := range durKeys {
		if v, ok := obj[k].(string); ok && v == "0s" {
			delete(obj, k)
		}
	}
	if srvs, ok := obj["mcpServers"].(map[string]any); ok {
		for _, sv := range srvs {
			if sm, ok := sv.(map[string]any); ok {
				for _, k := range durKeys {
					if v, ok := sm[k].(string); ok && v == "0s" {
						delete(sm, k)
					}
				}
			}
		}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(obj); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// MarshalJSON omits zero Duration cleanly when serialized by encoding/json on pointer/value fields.
// Note: Duration already implements MarshalJSON; zero raw Duration would serialize as "0s",
// which ApplyDefaults treats as unset.

// ParseImportJSON parses common MCP client configuration snippets into a server map.
// Supports:
//  1. {"mcpServers": { ... }}  (Claude Desktop, Cursor, Claude Code, mcplazy)
//  2. {"servers": { ... }}     (VS Code .vscode/mcp.json)
//  3. {"my_server": { ... }}   (bare map of server configs)
func ParseImportJSON(raw []byte) (map[string]ServerConfig, error) {
	trimmed := bytes.TrimSpace(stripUTF8BOM(raw))
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, errors.New("import payload must be a JSON object")
	}

	var top map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &top); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}

	var rawMap json.RawMessage
	switch {
	case len(top["mcpServers"]) > 0:
		rawMap = top["mcpServers"]
	case len(top["servers"]) > 0:
		rawMap = top["servers"]
	default:
		if len(top["command"]) > 0 || len(top["url"]) > 0 || len(top["serverUrl"]) > 0 || len(top["httpUrl"]) > 0 {
			return nil, errors.New(`single unnamed server object detected; wrap it as {"my_server": {...}} or {"mcpServers": {"my_server": {...}}}`)
		}
		rawMap = trimmed
	}

	type importEntry struct {
		Description      string            `json:"description,omitempty"`
		Command          string            `json:"command,omitempty"`
		Args             []string          `json:"args,omitempty"`
		Env              map[string]string `json:"env,omitempty"`
		Dir              string            `json:"dir,omitempty"`
		Cwd              string            `json:"cwd,omitempty"`
		URL              string            `json:"url,omitempty"`
		ServerURL        string            `json:"serverUrl,omitempty"`
		HTTPURL          string            `json:"httpUrl,omitempty"`
		Headers          map[string]string `json:"headers,omitempty"`
		Tags             []string          `json:"tags,omitempty"`
		AllowTools       []string          `json:"allowTools,omitempty"`
		DenyTools        []string          `json:"denyTools,omitempty"`
		AskTools         []string          `json:"askTools,omitempty"`
		CacheTools       []string          `json:"cacheTools,omitempty"`
		CacheTTL         Duration          `json:"cacheTTL,omitempty"`
		IdleTimeout      Duration          `json:"idleTimeout,omitempty"`
		StartupTimeout   Duration          `json:"startupTimeout,omitempty"`
		CallTimeout      Duration          `json:"callTimeout,omitempty"`
		MaxConcurrent    int               `json:"maxConcurrent,omitempty"`
		RateLimitPerMin  int               `json:"rateLimitPerMin,omitempty"`
		RateLimitBurst   int               `json:"rateLimitBurst,omitempty"`
		CircuitThreshold int               `json:"circuitThreshold,omitempty"`
		CircuitCooldown  Duration          `json:"circuitCooldown,omitempty"`
		ValidateArgs       *bool             `json:"validateArgs,omitempty"`
		RedactSecrets      *bool             `json:"redactSecrets,omitempty"`
		PinTools           *bool             `json:"pinTools,omitempty"`
		BlockPoisonedTools *bool             `json:"blockPoisonedTools,omitempty"`
		BlockSecretArgs    *bool             `json:"blockSecretArgs,omitempty"`
		BlockPrivateNet    *bool             `json:"blockPrivateNet,omitempty"`
		AllowedPaths       []string          `json:"allowedPaths,omitempty"`
		MaxResultBytes     int               `json:"maxResultBytes,omitempty"`
		StripFields        []string          `json:"stripFields,omitempty"`
		MaxArrayItems      int               `json:"maxArrayItems,omitempty"`
		MaxMemoryMB        int               `json:"maxMemoryMB,omitempty"`
		MaxProcesses       int               `json:"maxProcesses,omitempty"`
		MaxCPUPercent      int               `json:"maxCPUPercent,omitempty"`
		InheritEnv         *bool             `json:"inheritEnv,omitempty"`
		KeepWarm         bool              `json:"keepWarm,omitempty"`
		Disabled         bool              `json:"disabled,omitempty"`
	}

	var entries map[string]importEntry
	if err := json.Unmarshal(rawMap, &entries); err != nil {
		return nil, fmt.Errorf("parse server entries: %w", err)
	}
	if len(entries) == 0 {
		return nil, errors.New("no MCP server entries found in JSON")
	}

	out := make(map[string]ServerConfig, len(entries))
	for name, e := range entries {
		cleanName := strings.TrimSpace(name)
		if cleanName == "" || cleanName == "*" {
			return nil, fmt.Errorf("invalid server name %q", name)
		}
		dir := strings.TrimSpace(e.Dir)
		if dir == "" {
			dir = strings.TrimSpace(e.Cwd)
		}
		u := strings.TrimSpace(e.URL)
		if u == "" {
			u = strings.TrimSpace(e.ServerURL)
		}
		if u == "" {
			u = strings.TrimSpace(e.HTTPURL)
		}
		sc := ServerConfig{
			Description:      e.Description,
			Command:          strings.TrimSpace(e.Command),
			Args:             e.Args,
			Env:              e.Env,
			Dir:              dir,
			URL:              u,
			Headers:          e.Headers,
			Tags:             e.Tags,
			AllowTools:       e.AllowTools,
			DenyTools:        e.DenyTools,
			AskTools:         e.AskTools,
			CacheTools:       e.CacheTools,
			CacheTTL:         e.CacheTTL,
			IdleTimeout:      e.IdleTimeout,
			StartupTimeout:   e.StartupTimeout,
			CallTimeout:      e.CallTimeout,
			MaxConcurrent:    e.MaxConcurrent,
			RateLimitPerMin:  e.RateLimitPerMin,
			RateLimitBurst:   e.RateLimitBurst,
			CircuitThreshold: e.CircuitThreshold,
			CircuitCooldown:  e.CircuitCooldown,
			ValidateArgs:       e.ValidateArgs,
			RedactSecrets:      e.RedactSecrets,
			PinTools:           e.PinTools,
			BlockPoisonedTools: e.BlockPoisonedTools,
			BlockSecretArgs:    e.BlockSecretArgs,
			BlockPrivateNet:    e.BlockPrivateNet,
			AllowedPaths:       e.AllowedPaths,
			MaxResultBytes:     e.MaxResultBytes,
			StripFields:        e.StripFields,
			MaxArrayItems:      e.MaxArrayItems,
			MaxMemoryMB:        e.MaxMemoryMB,
			MaxProcesses:       e.MaxProcesses,
			MaxCPUPercent:      e.MaxCPUPercent,
			InheritEnv:         e.InheritEnv,
			KeepWarm:         e.KeepWarm,
			Disabled:         e.Disabled,
		}
		if sc.Command == "" && sc.URL == "" {
			return nil, fmt.Errorf("server %q must specify either command or url", cleanName)
		}
		if sc.Command != "" && sc.URL != "" {
			return nil, fmt.Errorf("server %q cannot specify both command and url", cleanName)
		}
		out[cleanName] = sc
	}
	return out, nil
}

const starterConfigTemplate = `{
  "cachePath": "tools_cache.json",
  "idleTimeout": "5m",
  "maxRunningServers": 4,
  "validateArgs": true,
  "redactSecrets": true,
  "maxResultBytes": 65536,
  "loopThreshold": 5,
  "mcpServers": {
    "filesystem": {
      "description": "Local filesystem tools (edit args/allowedPaths before use)",
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "."],
      "tags": ["file", "local"],
      "denyTools": ["delete_*", "remove_*"],
      "allowedPaths": ["."],
      "maxConcurrent": 4
    }
  }
}
`

// WriteStarterConfig creates a minimal, valid starter config.json at cfgPath.
// Uses O_CREATE|O_EXCL with 0600 permissions so an existing config file is never overwritten.
func WriteStarterConfig(cfgPath string) error {
	clean := strings.TrimSpace(cfgPath)
	if clean == "" {
		return errors.New("config: empty target path")
	}
	dir := filepath.Dir(clean)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	f, err := os.OpenFile(clean, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("config file %q already exists; refusing to overwrite", clean)
		}
		return err
	}
	_, wErr := f.WriteString(starterConfigTemplate)
	cErr := f.Close()
	if wErr != nil {
		_ = os.Remove(clean)
		return wErr
	}
	if cErr != nil {
		_ = os.Remove(clean)
		return cErr
	}
	return nil
}
