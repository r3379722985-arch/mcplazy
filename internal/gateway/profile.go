package gateway

import (
	"context"
	"sort"
	"strings"

	"github.com/r3379722985-arch/mcplazy/internal/config"
)

type profileCtxKey struct{}

// WithProfile attaches a virtual profile name to ctx for scoped MCP routing (/mcp/<profile> or -profile).
func WithProfile(ctx context.Context, profileName string) context.Context {
	clean := strings.TrimSpace(profileName)
	if clean == "" {
		return ctx
	}
	return context.WithValue(ctx, profileCtxKey{}, clean)
}

// ProfileFromContext returns the active virtual profile name from ctx, or "" for the default full gateway.
func ProfileFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(profileCtxKey{}).(string)
	return v
}

// ProfileSummary describes a configured virtual profile for Web Console / Connect display.
type ProfileSummary struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Servers     []string `json:"servers,omitempty"`
	AllowCount  int      `json:"allow_count,omitempty"`
	DenyCount   int      `json:"deny_count,omitempty"`
	AskCount    int      `json:"ask_count,omitempty"`
}

func (g *Gateway) resolveProfile(ctx context.Context) (string, config.ProfileConfig, bool, bool) {
	pName := ProfileFromContext(ctx)
	if pName == "" {
		return "", config.ProfileConfig{}, false, true
	}
	g.cfgMu.RLock()
	defer g.cfgMu.RUnlock()
	if g.cfg == nil {
		return pName, config.ProfileConfig{}, true, false
	}
	prof, ok := g.cfg.Profiles[pName]
	return pName, prof, true, ok
}

// HasProfile reports whether a named virtual profile is configured.
func (g *Gateway) HasProfile(name string) bool {
	g.cfgMu.RLock()
	defer g.cfgMu.RUnlock()
	if g.cfg == nil {
		return false
	}
	_, ok := g.cfg.Profiles[name]
	return ok
}

func (g *Gateway) profileSummaries() []ProfileSummary {
	g.cfgMu.RLock()
	defer g.cfgMu.RUnlock()
	if g.cfg == nil || len(g.cfg.Profiles) == 0 {
		return nil
	}
	names := make([]string, 0, len(g.cfg.Profiles))
	for n := range g.cfg.Profiles {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]ProfileSummary, 0, len(names))
	for _, n := range names {
		p := g.cfg.Profiles[n]
		out = append(out, ProfileSummary{
			Name:        n,
			Description: p.Description,
			Servers:     p.Servers,
			AllowCount:  len(p.AllowTools),
			DenyCount:   len(p.DenyTools),
			AskCount:    len(p.AskTools),
		})
	}
	return out
}
