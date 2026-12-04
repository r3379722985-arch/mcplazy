package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	DefaultIdleTimeout      = 5 * time.Minute
	DefaultStartupTimeout   = 30 * time.Second
	DefaultCallTimeout      = 60 * time.Second
	DefaultReapInterval     = 15 * time.Second
	DefaultCircuitThreshold = 3
	DefaultCircuitCooldown  = 30 * time.Second
	DefaultMaxResultBytes   = 64 * 1024 // 64 KiB
	DefaultLoopWindow       = 60 * time.Second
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
	CachePath         string                  `json:"cachePath"`
	IdleTimeout       Duration                `json:"idleTimeout"`
	StartupTimeout    Duration                `json:"startupTimeout"`
	CallTimeout       Duration                `json:"callTimeout"`
	ReapInterval      Duration                `json:"reapInterval"`
	MaxRunningServers int                     `json:"maxRunningServers,omitempty"`
	CircuitThreshold  int                     `json:"circuitThreshold,omitempty"`
	CircuitCooldown   Duration                `json:"circuitCooldown,omitempty"`
	ValidateArgs      *bool                   `json:"validateArgs,omitempty"`
	RedactSecrets     *bool                   `json:"redactSecrets,omitempty"`
	MaxResultBytes    int                     `json:"maxResultBytes,omitempty"`
	SpillDir          string                  `json:"spillDir,omitempty"`
	LoopThreshold     int                     `json:"loopThreshold,omitempty"`
	LoopWindow        Duration                `json:"loopWindow,omitempty"`
	Servers           map[string]ServerConfig `json:"mcpServers"`
}

// ServerConfig describes a single downstream MCP server (local stdio or remote Streamable HTTP).
type ServerConfig struct {
	Description      string            `json:"description,omitempty"`
	Command          string            `json:"command,omitempty"`
	Args             []string          `json:"args,omitempty"`
	Env              map[string]string `json:"env,omitempty"`
	Dir              string            `json:"dir,omitempty"`
	URL              string            `json:"url,omitempty"`
	Headers          map[string]string `json:"headers,omitempty"`
	Tags             []string          `json:"tags,omitempty"`
	AllowTools       []string          `json:"allowTools,omitempty"`
	DenyTools        []string          `json:"denyTools,omitempty"`
	IdleTimeout      Duration          `json:"idleTimeout,omitempty"`
	StartupTimeout   Duration          `json:"startupTimeout,omitempty"`
	CallTimeout      Duration          `json:"callTimeout,omitempty"`
	MaxConcurrent    int               `json:"maxConcurrent,omitempty"`
	CircuitThreshold int               `json:"circuitThreshold,omitempty"`
	CircuitCooldown  Duration          `json:"circuitCooldown,omitempty"`
	ValidateArgs     *bool             `json:"validateArgs,omitempty"`
	RedactSecrets    *bool             `json:"redactSecrets,omitempty"`
	MaxResultBytes   int               `json:"maxResultBytes,omitempty"`
	InheritEnv       *bool             `json:"inheritEnv,omitempty"`
	KeepWarm         bool              `json:"keepWarm,omitempty"`
	Disabled         bool              `json:"disabled,omitempty"`
}

// ValidateArgsEnabled reports whether pre-flight JSON Schema argument validation is enabled.
func (s ServerConfig) ValidateArgsEnabled() bool {
	if s.ValidateArgs == nil {
		return true
	}
	return *s.ValidateArgs
}

// RedactSecretsEnabled reports whether output secret redaction is enabled.
func (s ServerConfig) RedactSecretsEnabled() bool {
	if s.RedactSecrets == nil {
		return true
	}
	return *s.RedactSecrets
}

// InheritEnvEnabled reports whether the child process inherits the host environment.
func (s ServerConfig) InheritEnvEnabled() bool {
	if s.InheritEnv == nil {
		return true
	}
	return *s.InheritEnv
}

// IsRemote reports whether this server connects over Streamable HTTP instead of local stdio.
func (s ServerConfig) IsRemote() bool {
	return s.URL != ""
}

// Transport returns "http" for remote servers and "stdio" for local subprocess servers.
func (s ServerConfig) Transport() string {
	if s.IsRemote() {
		return "http"
	}
	return "stdio"
}

// ExpandEnvString expands ${VAR} and ${VAR:-default} placeholders using os.LookupEnv.
func ExpandEnvString(s string) string {
	if !strings.Contains(s, "${") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if i+1 < len(s) && s[i] == '$' && s[i+1] == '{' {
			end := strings.IndexByte(s[i+2:], '}')
			if end >= 0 {
				expr := s[i+2 : i+2+end]
				name, defVal, hasDef := strings.Cut(expr, ":-")
				if name == "" {
					b.WriteString(s[i : i+2+end+1])
					i += 2 + end + 1
					continue
				}
				if val, ok := os.LookupEnv(name); ok && (val != "" || !hasDef) {
					b.WriteString(val)
				} else if hasDef {
					b.WriteString(defVal)
				}
				i += 2 + end + 1
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// SameLaunchSpec reports whether two ServerConfigs spawn the exact same OS process.
func (s ServerConfig) SameLaunchSpec(other ServerConfig) bool {
	if s.Command != other.Command || s.Dir != other.Dir || s.URL != other.URL || s.InheritEnvEnabled() != other.InheritEnvEnabled() {
		return false
	}
	if len(s.Args) != len(other.Args) {
		return false
	}
	for i := range s.Args {
		if s.Args[i] != other.Args[i] {
			return false
		}
	}
	if len(s.Env) != len(other.Env) {
		return false
	}
	for k, v := range s.Env {
		if ov, ok := other.Env[k]; !ok || ov != v {
			return false
		}
	}
	if len(s.Headers) != len(other.Headers) {
		return false
	}
	for k, v := range s.Headers {
		if ov, ok := other.Headers[k]; !ok || ov != v {
			return false
		}
	}
	return true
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

func boolPtr(v bool) *bool { return &v }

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

// ApplyDefaults fills missing timeouts, guard defaults, and resolves relative paths.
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
	if c.CircuitThreshold == 0 {
		c.CircuitThreshold = DefaultCircuitThreshold
	}
	if c.CircuitCooldown.Duration <= 0 {
		c.CircuitCooldown.Duration = DefaultCircuitCooldown
	}
	if c.MaxResultBytes == 0 {
		c.MaxResultBytes = DefaultMaxResultBytes
	}
	if c.ValidateArgs == nil {
		c.ValidateArgs = boolPtr(true)
	}
	if c.RedactSecrets == nil {
		c.RedactSecrets = boolPtr(true)
	}
	c.CachePath = ExpandEnvString(c.CachePath)
	c.SpillDir = ExpandEnvString(c.SpillDir)
	if c.CachePath == "" {
		c.CachePath = "tools_cache.json"
	}
	if !filepath.IsAbs(c.CachePath) && baseDir != "" && baseDir != "." {
		c.CachePath = filepath.Join(baseDir, c.CachePath)
	}
	if c.LoopWindow.Duration <= 0 {
		c.LoopWindow.Duration = DefaultLoopWindow
	}
	if c.SpillDir != "" && !filepath.IsAbs(c.SpillDir) && baseDir != "" && baseDir != "." {
		c.SpillDir = filepath.Join(baseDir, c.SpillDir)
	}
	for name, srv := range c.Servers {
		srv.Command = strings.TrimSpace(ExpandEnvString(srv.Command))
		srv.Dir = strings.TrimSpace(ExpandEnvString(srv.Dir))
		if srv.Dir != "" && !filepath.IsAbs(srv.Dir) && baseDir != "" && baseDir != "." {
			srv.Dir = filepath.Join(baseDir, srv.Dir)
		}
		srv.URL = strings.TrimSpace(ExpandEnvString(srv.URL))
		if len(srv.Headers) > 0 {
			expandedHeaders := make(map[string]string, len(srv.Headers))
			for k, v := range srv.Headers {
				expandedHeaders[k] = ExpandEnvString(v)
			}
			srv.Headers = expandedHeaders
		}
		if len(srv.Args) > 0 {
			expandedArgs := make([]string, len(srv.Args))
			for i, a := range srv.Args {
				expandedArgs[i] = ExpandEnvString(a)
			}
			srv.Args = expandedArgs
		}
		if len(srv.Env) > 0 {
			expandedEnv := make(map[string]string, len(srv.Env))
			for k, v := range srv.Env {
				expandedEnv[k] = ExpandEnvString(v)
			}
			srv.Env = expandedEnv
		}
		if srv.IdleTimeout.Duration <= 0 {
			srv.IdleTimeout.Duration = c.IdleTimeout.Duration
		}
		if srv.StartupTimeout.Duration <= 0 {
			srv.StartupTimeout.Duration = c.StartupTimeout.Duration
		}
		if srv.CallTimeout.Duration <= 0 {
			srv.CallTimeout.Duration = c.CallTimeout.Duration
		}
		if srv.CircuitThreshold == 0 {
			srv.CircuitThreshold = c.CircuitThreshold
		}
		if srv.CircuitCooldown.Duration <= 0 {
			srv.CircuitCooldown.Duration = c.CircuitCooldown.Duration
		}
		if srv.MaxResultBytes == 0 {
			srv.MaxResultBytes = c.MaxResultBytes
		}
		if srv.ValidateArgs == nil {
			srv.ValidateArgs = boolPtr(*c.ValidateArgs)
		}
		if srv.RedactSecrets == nil {
			srv.RedactSecrets = boolPtr(*c.RedactSecrets)
		}
		c.Servers[name] = srv
	}
}

// Validate checks required fields, limits, and tool glob syntax.
func (c *Config) Validate() error {
	if c.MaxRunningServers < 0 {
		return errors.New("config: maxRunningServers cannot be negative")
	}
	if c.CircuitThreshold < -1 {
		return errors.New("config: circuitThreshold must be >= -1")
	}
	if c.MaxResultBytes < -1 {
		return errors.New("config: maxResultBytes must be >= -1")
	}
	if c.LoopThreshold < 0 || c.LoopThreshold == 1 {
		return errors.New("config: loopThreshold must be 0 (disabled) or >= 2")
	}
	if len(c.Servers) == 0 {
		return errors.New("config: mcpServers must contain at least one server")
	}
	for name, srv := range c.Servers {
		if name == "" {
			return errors.New("config: server name cannot be empty")
		}
		if name == "*" {
			return errors.New(`config: server name "*" is reserved`)
		}
		if srv.Disabled {
			continue
		}
		if srv.Command == "" && srv.URL == "" {
			return fmt.Errorf("config: server %q must specify either command or url", name)
		}
		if srv.Command != "" && srv.URL != "" {
			return fmt.Errorf("config: server %q cannot specify both command and url", name)
		}
		if srv.URL != "" {
			u, err := url.ParseRequestURI(srv.URL)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				return fmt.Errorf("config: server %q has invalid http/https url %q", name, srv.URL)
			}
		}
		if srv.MaxConcurrent < 0 {
			return fmt.Errorf("config: server %q maxConcurrent cannot be negative", name)
		}
		if srv.CircuitThreshold < -1 {
			return fmt.Errorf("config: server %q circuitThreshold must be >= -1", name)
		}
		if srv.MaxResultBytes < -1 {
			return fmt.Errorf("config: server %q maxResultBytes must be >= -1", name)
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
		if srv.IsRemote() {
			u, err := url.ParseRequestURI(srv.URL)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				res.Error = fmt.Sprintf("invalid url %q", srv.URL)
			} else {
				res.Path = srv.URL
				res.OK = true
			}
			results = append(results, res)
			continue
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
