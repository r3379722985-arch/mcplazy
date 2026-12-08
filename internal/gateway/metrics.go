package gateway

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/r3379722985-arch/mcplazy/internal/pool"
)

func escapePromLabel(v string) string {
	v = strings.ReplaceAll(v, `\`, `\\`)
	v = strings.ReplaceAll(v, `"`, `\"`)
	v = strings.ReplaceAll(v, "\n", `\n`)
	return v
}

func (g *Gateway) serveMetrics(w http.ResponseWriter, r *http.Request, opts HTTPOptions) {
	setWriteDeadline(w, 15*time.Second)
	if !allowedHostHeader(r.Host, opts.AllowedHosts) {
		http.Error(w, "forbidden Host header", http.StatusForbidden)
		return
	}
	if opts.AuthToken != "" && !authorizedBearer(r.Header.Get("Authorization"), opts.AuthToken) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="mcplazy"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}

	srvStats := g.pool.Stats()
	gStats := g.guard.Snapshot()
	cStats := g.cache.Snapshot()
	tStats := g.catalog.TokenSavings()
	pendingCount := len(g.approvals.Pending())
	uptime := time.Since(g.startedAt).Seconds()

	running := 0
	for _, s := range srvStats {
		if s.State == pool.StateRunning {
			running++
		}
	}

	var sb strings.Builder
	sb.WriteString("# HELP mcplazy_up Gateway liveness indicator.\n")
	sb.WriteString("# TYPE mcplazy_up gauge\n")
	sb.WriteString("mcplazy_up 1\n")

	sb.WriteString("# HELP mcplazy_uptime_seconds Gateway uptime in seconds.\n")
	sb.WriteString("# TYPE mcplazy_uptime_seconds gauge\n")
	fmt.Fprintf(&sb, "mcplazy_uptime_seconds %.3f\n", uptime)

	sb.WriteString("# HELP mcplazy_servers_configured Number of enabled downstream MCP servers.\n")
	sb.WriteString("# TYPE mcplazy_servers_configured gauge\n")
	fmt.Fprintf(&sb, "mcplazy_servers_configured %d\n", len(srvStats))

	sb.WriteString("# HELP mcplazy_servers_running Number of currently running downstream MCP servers.\n")
	sb.WriteString("# TYPE mcplazy_servers_running gauge\n")
	fmt.Fprintf(&sb, "mcplazy_servers_running %d\n", running)

	sb.WriteString("# HELP mcplazy_server_running Whether a downstream server is currently running (1 or 0).\n")
	sb.WriteString("# TYPE mcplazy_server_running gauge\n")
	for _, s := range srvStats {
		v := 0
		if s.State == pool.StateRunning {
			v = 1
		}
		fmt.Fprintf(&sb, "mcplazy_server_running{server=\"%s\",transport=\"%s\"} %d\n", escapePromLabel(s.Name), escapePromLabel(s.Transport), v)
	}

	sb.WriteString("# HELP mcplazy_server_calls_total Cumulative downstream calls per server.\n")
	sb.WriteString("# TYPE mcplazy_server_calls_total counter\n")
	for _, s := range srvStats {
		fmt.Fprintf(&sb, "mcplazy_server_calls_total{server=\"%s\"} %d\n", escapePromLabel(s.Name), s.TotalCalls)
	}

	sb.WriteString("# HELP mcplazy_server_cold_starts_total Cumulative cold starts per server.\n")
	sb.WriteString("# TYPE mcplazy_server_cold_starts_total counter\n")
	for _, s := range srvStats {
		fmt.Fprintf(&sb, "mcplazy_server_cold_starts_total{server=\"%s\"} %d\n", escapePromLabel(s.Name), s.ColdStarts)
	}

	sb.WriteString("# HELP mcplazy_server_crashes_total Cumulative crashes per server.\n")
	sb.WriteString("# TYPE mcplazy_server_crashes_total counter\n")
	for _, s := range srvStats {
		fmt.Fprintf(&sb, "mcplazy_server_crashes_total{server=\"%s\"} %d\n", escapePromLabel(s.Name), s.Crashes)
	}

	sb.WriteString("# HELP mcplazy_server_memory_bytes Resident memory footprint per server in bytes.\n")
	sb.WriteString("# TYPE mcplazy_server_memory_bytes gauge\n")
	for _, s := range srvStats {
		fmt.Fprintf(&sb, "mcplazy_server_memory_bytes{server=\"%s\"} %d\n", escapePromLabel(s.Name), s.MemoryBytes)
	}

	sb.WriteString("# HELP mcplazy_server_in_flight Current in-flight calls per server.\n")
	sb.WriteString("# TYPE mcplazy_server_in_flight gauge\n")
	for _, s := range srvStats {
		fmt.Fprintf(&sb, "mcplazy_server_in_flight{server=\"%s\"} %d\n", escapePromLabel(s.Name), s.InFlight)
	}

	sb.WriteString("# HELP mcplazy_guard_blocks_total Security and safety guard blocks by reason.\n")
	sb.WriteString("# TYPE mcplazy_guard_blocks_total counter\n")
	fmt.Fprintf(&sb, "mcplazy_guard_blocks_total{reason=\"validation\"} %d\n", gStats.ValidationRejects)
	fmt.Fprintf(&sb, "mcplazy_guard_blocks_total{reason=\"loop\"} %d\n", gStats.LoopBlocks)
	fmt.Fprintf(&sb, "mcplazy_guard_blocks_total{reason=\"pin\"} %d\n", gStats.PinBlocks)
	fmt.Fprintf(&sb, "mcplazy_guard_blocks_total{reason=\"poison\"} %d\n", gStats.PoisonBlocks)
	fmt.Fprintf(&sb, "mcplazy_guard_blocks_total{reason=\"secret_arg\"} %d\n", gStats.SecretArgBlocks)
	fmt.Fprintf(&sb, "mcplazy_guard_blocks_total{reason=\"approval\"} %d\n", gStats.ApprovalDenies)
	fmt.Fprintf(&sb, "mcplazy_guard_blocks_total{reason=\"path\"} %d\n", gStats.PathBlocks)
	fmt.Fprintf(&sb, "mcplazy_guard_blocks_total{reason=\"rate_limit\"} %d\n", gStats.RateLimitBlocks)

	sb.WriteString("# HELP mcplazy_guard_redactions_total Total redacted secret matches.\n")
	sb.WriteString("# TYPE mcplazy_guard_redactions_total counter\n")
	fmt.Fprintf(&sb, "mcplazy_guard_redactions_total %d\n", gStats.Redactions)

	sb.WriteString("# HELP mcplazy_guard_spills_total Total oversized output spills to disk.\n")
	sb.WriteString("# TYPE mcplazy_guard_spills_total counter\n")
	fmt.Fprintf(&sb, "mcplazy_guard_spills_total %d\n", gStats.Spills)

	sb.WriteString("# HELP mcplazy_guard_bytes_spilled_total Total bytes spilled to disk.\n")
	sb.WriteString("# TYPE mcplazy_guard_bytes_spilled_total counter\n")
	fmt.Fprintf(&sb, "mcplazy_guard_bytes_spilled_total %d\n", gStats.BytesSpilled)

	sb.WriteString("# HELP mcplazy_guard_bytes_trimmed_total Total bytes saved by JSON response trimming.\n")
	sb.WriteString("# TYPE mcplazy_guard_bytes_trimmed_total counter\n")
	fmt.Fprintf(&sb, "mcplazy_guard_bytes_trimmed_total %d\n", gStats.BytesTrimmed)

	sb.WriteString("# HELP mcplazy_cache_hits_total Read-only result cache hits.\n")
	sb.WriteString("# TYPE mcplazy_cache_hits_total counter\n")
	fmt.Fprintf(&sb, "mcplazy_cache_hits_total %d\n", cStats.Hits)

	sb.WriteString("# HELP mcplazy_cache_misses_total Read-only result cache misses.\n")
	sb.WriteString("# TYPE mcplazy_cache_misses_total counter\n")
	fmt.Fprintf(&sb, "mcplazy_cache_misses_total %d\n", cStats.Misses)

	sb.WriteString("# HELP mcplazy_cache_coalesced_total Single-flight coalesced read calls.\n")
	sb.WriteString("# TYPE mcplazy_cache_coalesced_total counter\n")
	fmt.Fprintf(&sb, "mcplazy_cache_coalesced_total %d\n", cStats.Coalesced)

	sb.WriteString("# HELP mcplazy_cache_entries Current number of cached tool results.\n")
	sb.WriteString("# TYPE mcplazy_cache_entries gauge\n")
	fmt.Fprintf(&sb, "mcplazy_cache_entries %d\n", cStats.Entries)

	sb.WriteString("# HELP mcplazy_tokens_saved_estimate Estimated context tokens saved by lazy loading.\n")
	sb.WriteString("# TYPE mcplazy_tokens_saved_estimate gauge\n")
	fmt.Fprintf(&sb, "mcplazy_tokens_saved_estimate %d\n", tStats.SavedTokens)

	sb.WriteString("# HELP mcplazy_approvals_pending Currently parked HITL approval requests.\n")
	sb.WriteString("# TYPE mcplazy_approvals_pending gauge\n")
	fmt.Fprintf(&sb, "mcplazy_approvals_pending %d\n", pendingCount)

	_, _ = w.Write([]byte(sb.String()))
}
