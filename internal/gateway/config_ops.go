package gateway

import (
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/r3379722985-arch/mcplazy/internal/config"
)

// EditableServerConfig is a sanitized view of a server's raw disk configuration for the Web UI.
// Secret values in env/headers are NEVER returned; only key names are included.
type EditableServerConfig struct {
	Name          string   `json:"name"`
	Transport     string   `json:"transport"`
	Description   string   `json:"description,omitempty"`
	Command       string   `json:"command,omitempty"`
	Args          []string `json:"args,omitempty"`
	Dir           string   `json:"dir,omitempty"`
	URL           string   `json:"url,omitempty"`
	Tags          []string `json:"tags,omitempty"`
	AllowTools    []string `json:"allow_tools,omitempty"`
	DenyTools     []string `json:"deny_tools,omitempty"`
	IdleTimeout   string   `json:"idle_timeout,omitempty"`
	MaxConcurrent int      `json:"max_concurrent,omitempty"`
	KeepWarm      bool     `json:"keep_warm"`
	Disabled      bool     `json:"disabled"`
	ValidateArgs  bool     `json:"validate_args"`
	RedactSecrets bool     `json:"redact_secrets"`
	InheritEnv    bool     `json:"inherit_env"`
	EnvKeys       []string `json:"env_keys,omitempty"`
	HeaderKeys    []string `json:"header_keys,omitempty"`
}

// UpsertServerRequest updates or adds a server entry in config.json without exposing or clobbering untouched secrets.
type UpsertServerRequest struct {
	OriginalName  string             `json:"original_name,omitempty"`
	Name          string             `json:"name"`
	Transport     string             `json:"transport"` // "stdio" or "http"
	Description   string             `json:"description,omitempty"`
	Command       string             `json:"command,omitempty"`
	Args          []string           `json:"args,omitempty"`
	Dir           string             `json:"dir,omitempty"`
	URL           string             `json:"url,omitempty"`
	Tags          []string           `json:"tags,omitempty"`
	AllowTools    []string           `json:"allow_tools,omitempty"`
	DenyTools     []string           `json:"deny_tools,omitempty"`
	IdleTimeout   string             `json:"idle_timeout,omitempty"`
	MaxConcurrent int                `json:"max_concurrent,omitempty"`
	KeepWarm      bool               `json:"keep_warm"`
	Disabled      bool               `json:"disabled"`
	ValidateArgs  *bool              `json:"validate_args,omitempty"`
	RedactSecrets *bool              `json:"redact_secrets,omitempty"`
	InheritEnv    *bool              `json:"inherit_env,omitempty"`
	EnvPatch      map[string]*string `json:"env_patch,omitempty"`    // nil value deletes key; non-nil sets/updates; omitted preserves existing
	HeaderPatch   map[string]*string `json:"header_patch,omitempty"` // same secret-preserving semantics
}

func (g *Gateway) configPathSnapshot() string {
	g.cfgMu.RLock()
	defer g.cfgMu.RUnlock()
	return g.cfgPath
}

// GetEditableServerConfig returns a secret-free editable snapshot of a server from disk (or memory fallback).
func (g *Gateway) GetEditableServerConfig(name string) (EditableServerConfig, error) {
	g.reloadMu.Lock()
	defer g.reloadMu.Unlock()

	cfgPath := g.configPathSnapshot()
	var sc config.ServerConfig
	var globalValidate, globalRedact *bool
	var found bool
	if cfgPath != "" {
		raw, err := config.LoadRaw(cfgPath)
		if err != nil {
			return EditableServerConfig{}, err
		}
		globalValidate = raw.ValidateArgs
		globalRedact = raw.RedactSecrets
		sc, found = raw.Servers[name]
	} else {
		g.cfgMu.RLock()
		if g.cfg != nil {
			globalValidate = g.cfg.ValidateArgs
			globalRedact = g.cfg.RedactSecrets
			sc, found = g.cfg.Servers[name]
		}
		g.cfgMu.RUnlock()
	}
	if !found {
		return EditableServerConfig{}, fmt.Errorf("unknown server %q", name)
	}

	validateArgs := sc.ValidateArgsEnabled()
	if sc.ValidateArgs == nil && globalValidate != nil {
		validateArgs = *globalValidate
	}
	redactSecrets := sc.RedactSecretsEnabled()
	if sc.RedactSecrets == nil && globalRedact != nil {
		redactSecrets = *globalRedact
	}

	idleStr := ""
	if sc.IdleTimeout.Duration > 0 {
		idleStr = sc.IdleTimeout.Duration.String()
	}
	return EditableServerConfig{
		Name:          name,
		Transport:     sc.Transport(),
		Description:   sc.Description,
		Command:       sc.Command,
		Args:          sc.Args,
		Dir:           sc.Dir,
		URL:           sc.URL,
		Tags:          sc.Tags,
		AllowTools:    sc.AllowTools,
		DenyTools:     sc.DenyTools,
		IdleTimeout:   idleStr,
		MaxConcurrent: sc.MaxConcurrent,
		KeepWarm:      sc.KeepWarm,
		Disabled:      sc.Disabled,
		ValidateArgs:  validateArgs,
		RedactSecrets: redactSecrets,
		InheritEnv:    sc.InheritEnvEnabled(),
		EnvKeys:       sortedMapKeys(sc.Env),
		HeaderKeys:    sortedMapKeys(sc.Headers),
	}, nil
}

func applySecretPatch(existing map[string]string, patch map[string]*string) map[string]string {
	out := make(map[string]string, len(existing)+len(patch))
	for k, v := range existing {
		out[k] = v
	}
	for k, v := range patch {
		cleanK := strings.TrimSpace(k)
		if cleanK == "" {
			continue
		}
		if v == nil {
			delete(out, cleanK)
		} else {
			out[cleanK] = *v
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func cleanStringSlice(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	seen := make(map[string]struct{}, len(in))
	for _, s := range in {
		t := strings.TrimSpace(s)
		if t == "" {
			continue
		}
		if _, dup := seen[t]; dup {
			continue
		}
		seen[t] = struct{}{}
		out = append(out, t)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// UpsertServer creates or updates a server entry in config.json atomically and hot-reloads the gateway.
func (g *Gateway) UpsertServer(req UpsertServerRequest) error {
	g.reloadMu.Lock()
	defer g.reloadMu.Unlock()

	cfgPath := g.configPathSnapshot()
	if cfgPath == "" {
		return errors.New("gateway is running without a disk config path; cannot save changes")
	}

	name := strings.TrimSpace(req.Name)
	origName := strings.TrimSpace(req.OriginalName)
	if name == "" || name == "*" {
		return errors.New(`server name is required and cannot be "*"`)
	}

	raw, err := config.LoadRaw(cfgPath)
	if err != nil {
		return err
	}

	var base config.ServerConfig
	isEdit := origName != ""
	if isEdit {
		existing, ok := raw.Servers[origName]
		if !ok {
			return fmt.Errorf("original server %q not found", origName)
		}
		if origName != name {
			if _, collision := raw.Servers[name]; collision {
				return fmt.Errorf("server %q already exists", name)
			}
		}
		base = existing.Clone()
	} else {
		if _, exists := raw.Servers[name]; exists {
			return fmt.Errorf("server %q already exists", name)
		}
	}

	transport := strings.ToLower(strings.TrimSpace(req.Transport))
	if transport == "" {
		if strings.TrimSpace(req.URL) != "" {
			transport = "http"
		} else {
			transport = "stdio"
		}
	}
	if transport != "stdio" && transport != "http" {
		return fmt.Errorf("unsupported transport %q (expected stdio or http)", transport)
	}

	base.Description = strings.TrimSpace(req.Description)
	base.Tags = cleanStringSlice(req.Tags)
	base.AllowTools = cleanStringSlice(req.AllowTools)
	base.DenyTools = cleanStringSlice(req.DenyTools)
	base.MaxConcurrent = req.MaxConcurrent
	base.KeepWarm = req.KeepWarm
	base.Disabled = req.Disabled
	if req.ValidateArgs != nil {
		v := *req.ValidateArgs
		base.ValidateArgs = &v
	}
	if req.RedactSecrets != nil {
		v := *req.RedactSecrets
		base.RedactSecrets = &v
	}
	if req.InheritEnv != nil {
		v := *req.InheritEnv
		base.InheritEnv = &v
	}

	if rawIdle := strings.TrimSpace(req.IdleTimeout); rawIdle != "" {
		d, pErr := time.ParseDuration(rawIdle)
		if pErr != nil || d <= 0 {
			return fmt.Errorf("invalid idleTimeout %q (e.g. 5m, 30s)", rawIdle)
		}
		base.IdleTimeout = config.Duration{Duration: d}
	} else {
		base.IdleTimeout = config.Duration{}
	}

	if transport == "http" {
		base.URL = strings.TrimSpace(req.URL)
		base.Command = ""
		base.Args = nil
		base.Dir = ""
		base.Env = nil
		base.Headers = applySecretPatch(base.Headers, req.HeaderPatch)
	} else {
		base.Command = strings.TrimSpace(req.Command)
		var args []string
		for _, a := range req.Args {
			if a != "" {
				args = append(args, a)
			}
		}
		base.Args = args
		base.Dir = strings.TrimSpace(req.Dir)
		base.URL = ""
		base.Headers = nil
		base.Env = applySecretPatch(base.Env, req.EnvPatch)
	}

	if isEdit && origName != name {
		delete(raw.Servers, origName)
	}
	raw.Servers[name] = base

	if err := config.SaveAtomic(cfgPath, raw); err != nil {
		return err
	}
	if _, _, _, err := g.reloadConfigLocked("", false); err != nil {
		return err
	}
	action := "added"
	if isEdit {
		action = "updated"
	}
	g.events.Record(Event{
		Kind:    "config",
		Server:  name,
		Status:  "ok",
		Message: fmt.Sprintf("%s server %q (%s)", action, name, transport),
	})
	return nil
}

// DeleteServer removes a server from config.json atomically and hot-reloads the gateway.
func (g *Gateway) DeleteServer(name string) error {
	g.reloadMu.Lock()
	defer g.reloadMu.Unlock()

	cfgPath := g.configPathSnapshot()
	if cfgPath == "" {
		return errors.New("gateway is running without a disk config path; cannot delete server")
	}
	raw, err := config.LoadRaw(cfgPath)
	if err != nil {
		return err
	}
	if _, ok := raw.Servers[name]; !ok {
		return fmt.Errorf("unknown server %q", name)
	}
	if len(raw.Servers) <= 1 {
		return errors.New("cannot delete the last configured server")
	}
	delete(raw.Servers, name)

	if err := config.SaveAtomic(cfgPath, raw); err != nil {
		return err
	}
	if _, _, _, err := g.reloadConfigLocked("", false); err != nil {
		return err
	}
	g.events.Record(Event{
		Kind:    "config",
		Server:  name,
		Status:  "ok",
		Message: fmt.Sprintf("deleted server %q", name),
	})
	return nil
}

// ToggleServerDisabled enables or disables a server in config.json atomically and hot-reloads.
func (g *Gateway) ToggleServerDisabled(name string, disabled bool) error {
	g.reloadMu.Lock()
	defer g.reloadMu.Unlock()

	cfgPath := g.configPathSnapshot()
	if cfgPath == "" {
		return errors.New("gateway is running without a disk config path; cannot toggle server")
	}
	raw, err := config.LoadRaw(cfgPath)
	if err != nil {
		return err
	}
	sc, ok := raw.Servers[name]
	if !ok {
		return fmt.Errorf("unknown server %q", name)
	}
	sc.Disabled = disabled
	raw.Servers[name] = sc

	if err := config.SaveAtomic(cfgPath, raw); err != nil {
		return err
	}
	if _, _, _, err := g.reloadConfigLocked("", false); err != nil {
		return err
	}
	stateWord := "enabled"
	if disabled {
		stateWord = "disabled"
	}
	g.events.Record(Event{
		Kind:    "config",
		Server:  name,
		Status:  "ok",
		Message: fmt.Sprintf("%s server %q", stateWord, name),
	})
	return nil
}

// SetServerToolPolicy updates allowTools/denyTools for a server in config.json atomically and hot-reloads.
func (g *Gateway) SetServerToolPolicy(name string, allowTools, denyTools []string) error {
	g.reloadMu.Lock()
	defer g.reloadMu.Unlock()

	cfgPath := g.configPathSnapshot()
	if cfgPath == "" {
		return errors.New("gateway is running without a disk config path; cannot update policy")
	}
	raw, err := config.LoadRaw(cfgPath)
	if err != nil {
		return err
	}
	sc, ok := raw.Servers[name]
	if !ok {
		return fmt.Errorf("unknown server %q", name)
	}
	sc.AllowTools = cleanStringSlice(allowTools)
	sc.DenyTools = cleanStringSlice(denyTools)
	raw.Servers[name] = sc

	if err := config.SaveAtomic(cfgPath, raw); err != nil {
		return err
	}
	if _, _, _, err := g.reloadConfigLocked("", false); err != nil {
		return err
	}
	g.events.Record(Event{
		Kind:    "config",
		Server:  name,
		Status:  "ok",
		Message: fmt.Sprintf("updated tool policy (allow=%d deny=%d)", len(sc.AllowTools), len(sc.DenyTools)),
	})
	return nil
}

// ImportServers merges external Claude/Cursor/VS Code MCP server definitions into config.json atomically.
func (g *Gateway) ImportServers(rawJSON []byte, overwrite bool) (imported []string, skipped []string, err error) {
	g.reloadMu.Lock()
	defer g.reloadMu.Unlock()

	cfgPath := g.configPathSnapshot()
	if cfgPath == "" {
		return nil, nil, errors.New("gateway is running without a disk config path; cannot import servers")
	}
	parsed, err := config.ParseImportJSON(rawJSON)
	if err != nil {
		return nil, nil, err
	}
	raw, err := config.LoadRaw(cfgPath)
	if err != nil {
		return nil, nil, err
	}

	names := make([]string, 0, len(parsed))
	for n := range parsed {
		names = append(names, n)
	}
	sort.Strings(names)

	imported = make([]string, 0, len(names))
	skipped = make([]string, 0)
	for _, n := range names {
		sc := parsed[n]
		// Prevent recursive self-import if user pasted a snippet containing mcplazy itself.
		cmdBase := strings.ToLower(path.Base(strings.ReplaceAll(sc.Command, "\\", "/")))
		if strings.EqualFold(n, ServerName) || cmdBase == "mcplazy" || cmdBase == "mcplazy.exe" {
			skipped = append(skipped, n+" (self)")
			continue
		}
		if _, exists := raw.Servers[n]; exists && !overwrite {
			skipped = append(skipped, n)
			continue
		}
		raw.Servers[n] = sc
		imported = append(imported, n)
	}

	if len(imported) == 0 {
		return imported, skipped, nil
	}
	if err := config.SaveAtomic(cfgPath, raw); err != nil {
		return nil, nil, err
	}
	if _, _, _, err := g.reloadConfigLocked("", false); err != nil {
		return nil, nil, err
	}
	g.events.Record(Event{
		Kind:    "config",
		Server:  "*",
		Status:  "ok",
		Message: fmt.Sprintf("imported %d server(s): %s", len(imported), strings.Join(imported, ", ")),
	})
	return imported, skipped, nil
}
