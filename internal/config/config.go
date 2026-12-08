package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"reflect"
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
	DefaultApprovalTimeout  = 120 * time.Second
	DefaultCacheTTL         = 30 * time.Second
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
	ValidateArgs       *bool                   `json:"validateArgs,omitempty"`
	RedactSecrets      *bool                   `json:"redactSecrets,omitempty"`
	PinTools           *bool                   `json:"pinTools,omitempty"`
	BlockPoisonedTools *bool                   `json:"blockPoisonedTools,omitempty"`
	BlockSecretArgs    *bool                   `json:"blockSecretArgs,omitempty"`
	BlockPrivateNet    *bool                   `json:"blockPrivateNet,omitempty"`
	MaxResultBytes     int                     `json:"maxResultBytes,omitempty"`
	StripFields        []string                `json:"stripFields,omitempty"`
	MaxArrayItems      int                     `json:"maxArrayItems,omitempty"`
	SpillDir          string                  `json:"spillDir,omitempty"`
	LoopThreshold     int                      `json:"loopThreshold,omitempty"`
	LoopWindow        Duration                 `json:"loopWindow,omitempty"`
	ApprovalTimeout   Duration                 `json:"approvalTimeout,omitempty"`
	CacheTTL          Duration                 `json:"cacheTTL,omitempty"`
	AuditLogPath      string                   `json:"auditLogPath,omitempty"`
	AuditMaxSizeMB    int                      `json:"auditMaxSizeMB,omitempty"`
	RateLimitPerMin   int                      `json:"rateLimitPerMin,omitempty"`
	RateLimitBurst    int                      `json:"rateLimitBurst,omitempty"`
	Profiles          map[string]ProfileConfig `json:"profiles,omitempty"`
	Servers           map[string]ServerConfig  `json:"mcpServers"`
}

// ProfileConfig defines a virtual scoped MCP endpoint (/mcp/<profile> or -profile <name>).
type ProfileConfig struct {
	Description string   `json:"description,omitempty"`
	Servers     []string `json:"servers,omitempty"`
	AllowTools  []string `json:"allowTools,omitempty"`
	DenyTools   []string `json:"denyTools,omitempty"`
	AskTools    []string `json:"askTools,omitempty"`
}

// AllowsServer reports whether serverName is visible within this profile.
func (p ProfileConfig) AllowsServer(serverName string) bool {
	if len(p.Servers) == 0 {
		return true
	}
	for _, s := range p.Servers {
		if s == serverName || s == "*" {
			return true
		}
	}
	return false
}

// IsToolAllowed evaluates profile-level denyTools (highest precedence) and allowTools globs.
func (p ProfileConfig) IsToolAllowed(toolName string) bool {
	for _, pat := range p.DenyTools {
		if ok, err := path.Match(pat, toolName); err == nil && ok {
			return false
		}
	}
	if len(p.AllowTools) == 0 {
		return true
	}
	for _, pat := range p.AllowTools {
		if ok, err := path.Match(pat, toolName); err == nil && ok {
			return true
		}
	}
	return false
}

// RequiresApproval reports whether toolName matches any profile-level askTools glob.
func (p ProfileConfig) RequiresApproval(toolName string) bool {
	for _, pat := range p.AskTools {
		if ok, err := path.Match(pat, toolName); err == nil && ok {
			return true
		}
	}
	return false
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
	KeepWarm           bool              `json:"keepWarm,omitempty"`
	Disabled           bool              `json:"disabled,omitempty"`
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

// PinToolsEnabled reports whether SHA-256 tool schema pinning (anti-rug-pull quarantine) is enabled.
func (s ServerConfig) PinToolsEnabled() bool {
	return s.PinTools != nil && *s.PinTools
}

// BlockPoisonedToolsEnabled reports whether tools with static poisoning warnings are blocked from execution.
func (s ServerConfig) BlockPoisonedToolsEnabled() bool {
	return s.BlockPoisonedTools != nil && *s.BlockPoisonedTools
}

// BlockSecretArgsEnabled reports whether outbound tool arguments are scanned and blocked on leaked secrets.
func (s ServerConfig) BlockSecretArgsEnabled() bool {
	return s.BlockSecretArgs != nil && *s.BlockSecretArgs
}

// BlockPrivateNetEnabled reports whether remote HTTP servers block private/loopback/link-local SSRF destinations.
func (s ServerConfig) BlockPrivateNetEnabled() bool {
	return s.BlockPrivateNet != nil && *s.BlockPrivateNet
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
	if s.Command != other.Command || s.Dir != other.Dir || s.URL != other.URL || s.InheritEnvEnabled() != other.InheritEnvEnabled() || s.MaxMemoryMB != other.MaxMemoryMB || s.MaxProcesses != other.MaxProcesses || s.MaxCPUPercent != other.MaxCPUPercent || s.BlockPrivateNetEnabled() != other.BlockPrivateNetEnabled() {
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

// RequiresApproval reports whether toolName requires interactive HITL approval before execution.
func (s ServerConfig) RequiresApproval(toolName string) bool {
	for _, pat := range s.AskTools {
		if ok, err := path.Match(pat, toolName); err == nil && ok {
			return true
		}
	}
	return false
}

// IsToolCacheable reports whether toolName is explicitly opted into read-only result caching.
func (s ServerConfig) IsToolCacheable(toolName string) bool {
	for _, pat := range s.CacheTools {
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

func stripUTF8BOM(data []byte) []byte {
	return bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
}

// Load reads and validates a JSON config file, rejecting unknown/misspelled keys with suggestions.
func Load(cfgPath string) (*Config, error) {
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", cfgPath, err)
	}
	data = stripUTF8BOM(data)
	if err := checkUnknownConfigKeys(data); err != nil {
		return nil, fmt.Errorf("parse config %q: %w", cfgPath, err)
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

var (
	validConfigKeys  = structJSONKeys(reflect.TypeOf(Config{}))
	validServerKeys  = structJSONKeys(reflect.TypeOf(ServerConfig{}))
	validProfileKeys = structJSONKeys(reflect.TypeOf(ProfileConfig{}))

	commonKeyHints = map[string]string{
		"servers":   "mcpServers",
		"cwd":       "dir",
		"httpurl":   "url",
		"serverurl": "url",
		"cmd":       "command",
		"allow":     "allowTools",
		"deny":      "denyTools",
		"ask":       "askTools",
		"timeout":   "callTimeout",
		"envvars":   "env",
	}
)

func structJSONKeys(t reflect.Type) map[string]struct{} {
	keys := make(map[string]struct{}, t.NumField())
	for i := 0; i < t.NumField(); i++ {
		tag := t.Field(i).Tag.Get("json")
		if tag == "" || tag == "-" {
			continue
		}
		name, _, _ := strings.Cut(tag, ",")
		if name != "" {
			keys[name] = struct{}{}
		}
	}
	return keys
}

func isMetadataKey(k string) bool {
	return strings.HasPrefix(k, "$") || strings.HasPrefix(k, "_")
}

func suggestKey(unknown string, valid map[string]struct{}) string {
	low := strings.ToLower(unknown)
	if hint, ok := commonKeyHints[low]; ok {
		if _, validHint := valid[hint]; validHint {
			return hint
		}
	}
	for k := range valid {
		if strings.EqualFold(k, unknown) {
			return k
		}
	}
	best := ""
	bestDist := 4 // suggest only when edit distance <= 3
	candidates := make([]string, 0, len(valid))
	for k := range valid {
		candidates = append(candidates, k)
	}
	sort.Strings(candidates)
	for _, k := range candidates {
		d := levenshteinDist(low, strings.ToLower(k))
		if d < bestDist {
			bestDist = d
			best = k
		}
	}
	return best
}

func levenshteinDist(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	la, lb := len(ra), len(rb)
	if la == 0 {
		return lb
	}
	if lb == 0 {
		return la
	}
	prev := make([]int, lb+1)
	cur := make([]int, lb+1)
	for j := 0; j <= lb; j++ {
		prev[j] = j
	}
	for i := 1; i <= la; i++ {
		cur[0] = i
		for j := 1; j <= lb; j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			del := prev[j] + 1
			ins := cur[j-1] + 1
			sub := prev[j-1] + cost
			m := del
			if ins < m {
				m = ins
			}
			if sub < m {
				m = sub
			}
			cur[j] = m
		}
		prev, cur = cur, prev
	}
	return prev[lb]
}

func formatUnknownKeyErr(scope, key string, valid map[string]struct{}) error {
	if sug := suggestKey(key, valid); sug != "" {
		return fmt.Errorf("config: unknown key %q in %s (did you mean %q?)", key, scope, sug)
	}
	return fmt.Errorf("config: unknown key %q in %s", key, scope)
}

func checkUnknownConfigKeys(data []byte) error {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		// Let the main json.Unmarshal report syntax/type errors cleanly.
		return nil
	}
	topKeys := make([]string, 0, len(top))
	for k := range top {
		topKeys = append(topKeys, k)
	}
	sort.Strings(topKeys)
	for _, k := range topKeys {
		if isMetadataKey(k) {
			continue
		}
		if _, ok := validConfigKeys[k]; !ok {
			return formatUnknownKeyErr("top-level config", k, validConfigKeys)
		}
	}

	if rawSrvs, ok := top["mcpServers"]; ok && len(bytes.TrimSpace(rawSrvs)) > 0 && !bytes.Equal(bytes.TrimSpace(rawSrvs), []byte("null")) {
		var srvs map[string]json.RawMessage
		if err := json.Unmarshal(rawSrvs, &srvs); err == nil {
			sNames := make([]string, 0, len(srvs))
			for n := range srvs {
				sNames = append(sNames, n)
			}
			sort.Strings(sNames)
			for _, sName := range sNames {
				var fields map[string]json.RawMessage
				if err := json.Unmarshal(srvs[sName], &fields); err != nil {
					continue
				}
				fKeys := make([]string, 0, len(fields))
				for fk := range fields {
					fKeys = append(fKeys, fk)
				}
				sort.Strings(fKeys)
				for _, fk := range fKeys {
					if isMetadataKey(fk) {
						continue
					}
					if _, ok := validServerKeys[fk]; !ok {
						return formatUnknownKeyErr(fmt.Sprintf("server %q", sName), fk, validServerKeys)
					}
				}
			}
		}
	}

	if rawProfs, ok := top["profiles"]; ok && len(bytes.TrimSpace(rawProfs)) > 0 && !bytes.Equal(bytes.TrimSpace(rawProfs), []byte("null")) {
		var profs map[string]json.RawMessage
		if err := json.Unmarshal(rawProfs, &profs); err == nil {
			pNames := make([]string, 0, len(profs))
			for n := range profs {
				pNames = append(pNames, n)
			}
			sort.Strings(pNames)
			for _, pName := range pNames {
				var fields map[string]json.RawMessage
				if err := json.Unmarshal(profs[pName], &fields); err != nil {
					continue
				}
				fKeys := make([]string, 0, len(fields))
				for fk := range fields {
					fKeys = append(fKeys, fk)
				}
				sort.Strings(fKeys)
				for _, fk := range fKeys {
					if isMetadataKey(fk) {
						continue
					}
					if _, ok := validProfileKeys[fk]; !ok {
						return formatUnknownKeyErr(fmt.Sprintf("profile %q", pName), fk, validProfileKeys)
					}
				}
			}
		}
	}
	return nil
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
	if c.ApprovalTimeout.Duration <= 0 {
		c.ApprovalTimeout.Duration = DefaultApprovalTimeout
	}
	if c.CacheTTL.Duration <= 0 {
		c.CacheTTL.Duration = DefaultCacheTTL
	}
	c.AuditLogPath = strings.TrimSpace(ExpandEnvString(c.AuditLogPath))
	if c.AuditLogPath != "" && !filepath.IsAbs(c.AuditLogPath) && baseDir != "" && baseDir != "." {
		c.AuditLogPath = filepath.Join(baseDir, c.AuditLogPath)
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
		if srv.CacheTTL.Duration <= 0 {
			srv.CacheTTL.Duration = c.CacheTTL.Duration
		}
		if srv.RateLimitPerMin == 0 {
			srv.RateLimitPerMin = c.RateLimitPerMin
		}
		if srv.RateLimitBurst == 0 {
			srv.RateLimitBurst = c.RateLimitBurst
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
		if len(srv.StripFields) == 0 && len(c.StripFields) > 0 {
			srv.StripFields = append([]string(nil), c.StripFields...)
		}
		if srv.MaxArrayItems == 0 {
			srv.MaxArrayItems = c.MaxArrayItems
		}
		if srv.ValidateArgs == nil {
			srv.ValidateArgs = boolPtr(*c.ValidateArgs)
		}
		if srv.RedactSecrets == nil {
			srv.RedactSecrets = boolPtr(*c.RedactSecrets)
		}
		if srv.PinTools == nil && c.PinTools != nil {
			srv.PinTools = boolPtr(*c.PinTools)
		}
		if srv.BlockPoisonedTools == nil && c.BlockPoisonedTools != nil {
			srv.BlockPoisonedTools = boolPtr(*c.BlockPoisonedTools)
		}
		if srv.BlockSecretArgs == nil && c.BlockSecretArgs != nil {
			srv.BlockSecretArgs = boolPtr(*c.BlockSecretArgs)
		}
		if srv.BlockPrivateNet == nil && c.BlockPrivateNet != nil {
			srv.BlockPrivateNet = boolPtr(*c.BlockPrivateNet)
		}
		if len(srv.AllowedPaths) > 0 {
			expandedPaths := make([]string, 0, len(srv.AllowedPaths))
			for _, p := range srv.AllowedPaths {
				ep := strings.TrimSpace(ExpandEnvString(p))
				if ep == "" {
					continue
				}
				if !filepath.IsAbs(ep) && baseDir != "" && baseDir != "." {
					ep = filepath.Join(baseDir, ep)
				}
				expandedPaths = append(expandedPaths, filepath.Clean(ep))
			}
			srv.AllowedPaths = expandedPaths
		}
		c.Servers[name] = srv
	}
}

// Validate checks required fields, limits, and tool glob syntax.
func (c *Config) Validate() error {
	if c.MaxRunningServers < 0 {
		return errors.New("config: maxRunningServers cannot be negative")
	}
	if c.AuditMaxSizeMB < 0 {
		return errors.New("config: auditMaxSizeMB cannot be negative")
	}
	if c.RateLimitPerMin < 0 {
		return errors.New("config: rateLimitPerMin cannot be negative")
	}
	if c.RateLimitBurst < 0 {
		return errors.New("config: rateLimitBurst cannot be negative")
	}
	if c.CircuitThreshold < -1 {
		return errors.New("config: circuitThreshold must be >= -1")
	}
	if c.MaxResultBytes < -1 {
		return errors.New("config: maxResultBytes must be >= -1")
	}
	if c.MaxArrayItems < 0 {
		return errors.New("config: maxArrayItems cannot be negative")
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
		if srv.RateLimitPerMin < 0 {
			return fmt.Errorf("config: server %q rateLimitPerMin cannot be negative", name)
		}
		if srv.RateLimitBurst < 0 {
			return fmt.Errorf("config: server %q rateLimitBurst cannot be negative", name)
		}
		if srv.CircuitThreshold < -1 {
			return fmt.Errorf("config: server %q circuitThreshold must be >= -1", name)
		}
		if srv.MaxResultBytes < -1 {
			return fmt.Errorf("config: server %q maxResultBytes must be >= -1", name)
		}
		if srv.MaxArrayItems < 0 {
			return fmt.Errorf("config: server %q maxArrayItems cannot be negative", name)
		}
		if srv.MaxMemoryMB < 0 {
			return fmt.Errorf("config: server %q maxMemoryMB cannot be negative", name)
		}
		if srv.MaxProcesses < 0 {
			return fmt.Errorf("config: server %q maxProcesses cannot be negative", name)
		}
		if srv.MaxCPUPercent < 0 || srv.MaxCPUPercent > 100 {
			return fmt.Errorf("config: server %q maxCPUPercent must be between 0 and 100", name)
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
		for _, pat := range srv.AskTools {
			if _, err := path.Match(pat, ""); err != nil {
				return fmt.Errorf("config: server %q invalid askTools pattern %q: %w", name, pat, err)
			}
		}
		for _, pat := range srv.CacheTools {
			if _, err := path.Match(pat, ""); err != nil {
				return fmt.Errorf("config: server %q invalid cacheTools pattern %q: %w", name, pat, err)
			}
		}
	}
	for pName, prof := range c.Profiles {
		cleanP := strings.TrimSpace(pName)
		if cleanP == "" || strings.ContainsAny(cleanP, "/\\ ") {
			return fmt.Errorf("config: invalid profile name %q", pName)
		}
		for _, pat := range prof.AllowTools {
			if _, err := path.Match(pat, ""); err != nil {
				return fmt.Errorf("config: profile %q invalid allowTools pattern %q: %w", pName, pat, err)
			}
		}
		for _, pat := range prof.DenyTools {
			if _, err := path.Match(pat, ""); err != nil {
				return fmt.Errorf("config: profile %q invalid denyTools pattern %q: %w", pName, pat, err)
			}
		}
		for _, pat := range prof.AskTools {
			if _, err := path.Match(pat, ""); err != nil {
				return fmt.Errorf("config: profile %q invalid askTools pattern %q: %w", pName, pat, err)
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
