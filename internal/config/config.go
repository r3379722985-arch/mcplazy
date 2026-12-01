package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"time"
)

const (
	DefaultIdleTimeout    = 5 * time.Minute
	DefaultStartupTimeout = 30 * time.Second
	DefaultCallTimeout    = 60 * time.Second
	DefaultReapInterval   = 15 * time.Second
)

// Duration wraps time.Duration with JSON string/number unmarshaling.
type Duration struct {
	time.Duration
}

func (d *Duration) UnmarshalJSON(b []byte) error {
	var raw any
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	if raw == nil {
		d.Duration = 0
		return nil
	}
	switch v := raw.(type) {
	case string:
		if v == "" {
			d.Duration = 0
			return nil
		}
		parsed, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("invalid duration %q: %w", v, err)
		}
		d.Duration = parsed
		return nil
	case float64:
		d.Duration = time.Duration(v * float64(time.Second))
		return nil
	default:
		return fmt.Errorf("invalid duration type %T", raw)
	}
}

func (d Duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(d.Duration.String())
}

// Config is the top-level mcplazy configuration.
type Config struct {
	CachePath      string                  `json:"cachePath"`
	IdleTimeout    Duration                `json:"idleTimeout"`
	StartupTimeout Duration                `json:"startupTimeout"`
	CallTimeout    Duration                `json:"callTimeout"`
	ReapInterval   Duration                `json:"reapInterval"`
	Servers        map[string]ServerConfig `json:"mcpServers"`
}

// ServerConfig describes a single downstream stdio MCP server.
type ServerConfig struct {
	Description    string            `json:"description,omitempty"`
	Command        string            `json:"command"`
	Args           []string          `json:"args,omitempty"`
	Env            map[string]string `json:"env,omitempty"`
	Dir            string            `json:"dir,omitempty"`
	Tags           []string          `json:"tags,omitempty"`
	AllowTools     []string          `json:"allowTools,omitempty"`
	DenyTools      []string          `json:"denyTools,omitempty"`
	IdleTimeout    Duration          `json:"idleTimeout,omitempty"`
	StartupTimeout Duration          `json:"startupTimeout,omitempty"`
	CallTimeout    Duration          `json:"callTimeout,omitempty"`
	Disabled       bool              `json:"disabled,omitempty"`
}

// IsToolAllowed evaluates denyTools (highest precedence) and allowTools glob patterns.
func (s ServerConfig) IsToolAllowed(toolName string) bool {
	for _, pat := range s.DenyTools {
		if ok, err := path.Match(pat, toolName); err == nil && ok {
			return false
		}
	}
	if len(s.AllowTools) == 0 {
		return true
	}
	for _, pat := range s.AllowTools {
		if ok, err := path.Match(pat, toolName); err == nil && ok {
			return true
		}
	}
	return false
}

// CheckResult reports environment health for a single configured server.
type CheckResult struct {
	Server  string
	Command string
	Path    string
	OK      bool
	Error   string
}

// Load reads and validates a JSON config file.
func Load(cfgPath string) (*Config, error) {
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", cfgPath, err)
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config %q: %w", cfgPath, err)
	}
	cfg.ApplyDefaults(filepath.Dir(cfgPath))
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// ApplyDefaults fills missing timeouts and resolves relative cache paths.
func (c *Config) ApplyDefaults(baseDir string) {
	if c.IdleTimeout.Duration <= 0 {
		c.IdleTimeout.Duration = DefaultIdleTimeout
	}
	if c.StartupTimeout.Duration <= 0 {
		c.StartupTimeout.Duration = DefaultStartupTimeout
	}
	if c.CallTimeout.Duration <= 0 {
		c.CallTimeout.Duration = DefaultCallTimeout
	}
	if c.ReapInterval.Duration <= 0 {
		c.ReapInterval.Duration = DefaultReapInterval
	}
	if c.CachePath == "" {
		c.CachePath = "tools_cache.json"
	}
	if !filepath.IsAbs(c.CachePath) && baseDir != "" && baseDir != "." {
		c.CachePath = filepath.Join(baseDir, c.CachePath)
	}
	for name, srv := range c.Servers {
		if srv.IdleTimeout.Duration <= 0 {
			srv.IdleTimeout.Duration = c.IdleTimeout.Duration
		}
		if srv.StartupTimeout.Duration <= 0 {
			srv.StartupTimeout.Duration = c.StartupTimeout.Duration
		}
		if srv.CallTimeout.Duration <= 0 {
			srv.CallTimeout.Duration = c.CallTimeout.Duration
		}
		c.Servers[name] = srv
	}
}

// Validate checks required fields and tool glob syntax.
func (c *Config) Validate() error {
	if len(c.Servers) == 0 {
		return errors.New("config: mcpServers must contain at least one server")
	}
	for name, srv := range c.Servers {
		if name == "" {
			return errors.New("config: server name cannot be empty")
		}
		if srv.Disabled {
			continue
		}
		if srv.Command == "" {
			return fmt.Errorf("config: server %q missing command", name)
		}
		for _, pat := range srv.AllowTools {
			if _, err := path.Match(pat, ""); err != nil {
				return fmt.Errorf("config: server %q invalid allowTools pattern %q: %w", name, pat, err)
			}
		}
		for _, pat := range srv.DenyTools {
			if _, err := path.Match(pat, ""); err != nil {
				return fmt.Errorf("config: server %q invalid denyTools pattern %q: %w", name, pat, err)
			}
		}
	}
	return nil
}

// Check verifies that each enabled server's command exists in PATH and working dir is valid.
func (c *Config) Check() []CheckResult {
	names := make([]string, 0, len(c.Servers))
	for name, srv := range c.Servers {
		if !srv.Disabled {
			names = append(names, name)
		}
	}
	sort.Strings(names)

	results := make([]CheckResult, 0, len(names))
	for _, name := range names {
		srv := c.Servers[name]
		res := CheckResult{
			Server:  name,
			Command: srv.Command,
		}
		if srv.Dir != "" {
			info, err := os.Stat(srv.Dir)
			if err != nil {
				res.Error = fmt.Sprintf("invalid dir %q: %v", srv.Dir, err)
				results = append(results, res)
				continue
			}
			if !info.IsDir() {
				res.Error = fmt.Sprintf("dir %q is not a directory", srv.Dir)
				results = append(results, res)
				continue
			}
		}
		cmdTarget := srv.Command
		if srv.Dir != "" && !filepath.IsAbs(cmdTarget) && filepath.Base(cmdTarget) != cmdTarget {
			cmdTarget = filepath.Join(srv.Dir, cmdTarget)
		}
		resolved, err := exec.LookPath(cmdTarget)
		if err != nil {
			res.Error = fmt.Sprintf("command %q not found: %v", srv.Command, err)
			results = append(results, res)
			continue
		}
		res.Path = resolved
		res.OK = true
		results = append(results, res)
	}
	return results
}
