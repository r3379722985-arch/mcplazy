package gateway

import (
	"fmt"
	"sort"
	"strings"

	"github.com/r3379722985-arch/mcplazy/internal/catalog"
	"github.com/r3379722985-arch/mcplazy/internal/config"
)

// AuditFinding represents one security posture finding produced by `mcplazy -audit`.
type AuditFinding struct {
	Severity string `json:"severity"` // high, medium, info
	Server   string `json:"server,omitempty"`
	Tool     string `json:"tool,omitempty"`
	Code     string `json:"code"`
	Message  string `json:"message"`
}

// AuditReport summarizes the offline security posture check of config.json and tools_cache.json.
type AuditReport struct {
	ServersChecked int            `json:"servers_checked"`
	ToolsChecked   int            `json:"tools_checked"`
	HighCount      int            `json:"high_count"`
	MediumCount    int            `json:"medium_count"`
	InfoCount      int            `json:"info_count"`
	Findings       []AuditFinding `json:"findings"`
}

// RunSecurityAudit inspects configured servers and cached tool metadata without waking downstream processes.
func RunSecurityAudit(cfg *config.Config, cat *catalog.Catalog) AuditReport {
	rep := AuditReport{
		Findings: make([]AuditFinding, 0),
	}
	add := func(sev, srv, tool, code, msg string) {
		switch sev {
		case "high":
			rep.HighCount++
		case "medium":
			rep.MediumCount++
		default:
			rep.InfoCount++
		}
		rep.Findings = append(rep.Findings, AuditFinding{
			Severity: sev,
			Server:   srv,
			Tool:     tool,
			Code:     code,
			Message:  msg,
		})
	}

	if cfg.AuditLogPath == "" {
		add("info", "", "", "audit_log_disabled", "tamper-evident auditLogPath is not configured")
	}

	names := make([]string, 0, len(cfg.Servers))
	for name, sc := range cfg.Servers {
		if !sc.Disabled {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	rep.ServersChecked = len(names)

	for _, name := range names {
		sc := cfg.Servers[name]
		if !sc.IsRemote() && sc.InheritEnvEnabled() {
			add("medium", name, "", "env_inherited", "local stdio server inherits full host environment; consider inheritEnv=false")
		}
		if !sc.PinToolsEnabled() {
			add("medium", name, "", "pin_tools_disabled", "pinTools is disabled (vulnerable to silent rug-pull tool definition drift)")
		}
		if !sc.BlockPoisonedToolsEnabled() {
			add("medium", name, "", "poison_block_disabled", "blockPoisonedTools is disabled (poisoned tool metadata is warned only)")
		}
		if !sc.BlockSecretArgsEnabled() {
			add("info", name, "", "secret_arg_dlp_disabled", "blockSecretArgs outbound argument DLP is disabled")
		}
		if sc.IsRemote() && !sc.BlockPrivateNetEnabled() {
			add("medium", name, "", "ssrf_guard_disabled", "remote HTTP server has blockPrivateNet disabled (SSRF / DNS-rebinding risk)")
		}
		if !sc.IsRemote() && sc.MaxMemoryMB == 0 && sc.MaxProcesses == 0 && sc.MaxCPUPercent == 0 {
			add("info", name, "", "no_process_quotas", "maxMemoryMB / maxProcesses / maxCPUPercent quotas are unset")
		}
		if len(sc.AllowTools) == 0 && len(sc.DenyTools) == 0 && len(sc.AskTools) == 0 {
			add("info", name, "", "permissive_policy", "no allowTools, denyTools, or askTools restrictions configured")
		}

		if cat != nil {
			tools := cat.ListTools(name, nil)
			rep.ToolsChecked += len(tools)
			for _, t := range tools {
				if len(t.Warnings) > 0 {
					add("high", name, t.Name, "tool_poisoning", fmt.Sprintf("static poisoning warnings: %s", strings.Join(t.Warnings, ", ")))
				}
				if sc.PinToolsEnabled() && (t.Quarantined || t.PinStatus != "pinned") {
					add("high", name, t.Name, "tool_unpinned_or_drifted", fmt.Sprintf("tool pin status is %q (quarantined); review and re-pin", t.PinStatus))
				}
			}
		}
	}

	if len(cfg.Profiles) > 0 {
		pNames := make([]string, 0, len(cfg.Profiles))
		for pn := range cfg.Profiles {
			pNames = append(pNames, pn)
		}
		sort.Strings(pNames)
		for _, pn := range pNames {
			prof := cfg.Profiles[pn]
			for _, srvRef := range prof.Servers {
				if srvRef == "*" {
					continue
				}
				if _, exists := cfg.Servers[srvRef]; !exists {
					add("medium", srvRef, "", "profile_unknown_server", fmt.Sprintf("profile %q references unknown server %q", pn, srvRef))
				}
			}
		}
	}

	return rep
}
