# mcplazy

A zero-dependency Go lazy-loading MCP (Model Context Protocol) gateway supporting both **stdio** and **shared Streamable HTTP daemon** modes, with hybrid routing to **local stdio** and **remote Streamable HTTP** downstream servers.

Solves two problems when local AI agents mount multiple MCP servers:
1. **Context token bloat** — exposes only 6 lightweight meta-tools (`list_servers`, `search_tools`, `invoke_tool`, `stop_server`, `reload_config`, `gateway_stats`), pre-validates arguments against cached schemas, redacts leaked secrets, and spills oversized outputs to temp files.
2. **Idle process memory waste** — keeps downstream MCP servers at **0 processes / 0 MB** when idle, cold-starting on demand with per-server circuit breaking, concurrency limits, LRU process caps, and full process-tree cleanup (`npx`/`uvx`).

## Install / Build

```bash
go install github.com/r3379722985-arch/mcplazy/cmd/mcplazy@latest
```

Or build from source:

```bash
go build -trimpath -ldflags="-s -w" -o mcplazy ./cmd/mcplazy
```

## Quick Start

1. Copy and edit `config.json`:
   - **Hybrid routing**: configure local servers with `command`/`args`, or remote Streamable HTTP MCP servers with `url`/`headers` (both support `${VAR}` and `${VAR:-default}` env interpolation).
   - **Process governance**: `maxRunningServers` (LRU cap), `idleTimeout`, `keepWarm`, `maxConcurrent`, `inheritEnv: false` (minimal OS env allowlist; pass `HTTP_PROXY`/`HTTPS_PROXY` explicitly in `env` if needed).
   - **Fault tolerance**: `circuitThreshold` (default `3`, `-1` disables), `circuitCooldown` (default `30s`).
   - **Safety & context guard**: `allowTools`/`denyTools`, `validateArgs` (default `true`, zero-cold-start JSON Schema subset validator supporting `type`/`required`/`properties`/`patternProperties`/`additionalProperties`/`enum`/`const`/`nullable`/`allOf`/`anyOf`/`oneOf`/local `$ref`; unsupported keywords fail open), `loopThreshold` (default `0` disabled; must be `0` or `>= 2` to block the Nth identical call within `loopWindow`), `redactSecrets` (default `true`), `maxResultBytes` (default `65536`, spills full oversized JSON including `structuredContent` to `spillDir` and returns a compact text preview).

```bash
cp config.example.json config.json
./mcplazy -config config.json -check
./mcplazy -config config.json -sync
```

2. Run in **single-client stdio mode** (default), with optional live Web Console:

```bash
./mcplazy -config /path/to/config.json
# Or with embedded Web Console at http://127.0.0.1:8788/ui/:
./mcplazy -config /path/to/config.json -ui 127.0.0.1:8788
```

3. Or run in **shared daemon mode** (includes the embedded Web Console at `http://127.0.0.1:8787/ui/` with real-time SSE updates, visual server & tool-policy management, JSON config import, schema-driven form/JSON tool playground, call replay & redacted stderr log viewer; pass `-no-ui` to disable):

```bash
# Generate a starter config.json on first run (never overwrites existing)
./mcplazy -init

# Start shared Streamable HTTP daemon (non-loopback binds require -auth-token / MCPLAZY_AUTH_TOKEN unless -allow-unauthenticated is passed)
./mcplazy -config /path/to/config.json -serve 127.0.0.1:8787 -open

# Point stdio-only clients (Claude Desktop, Cursor, etc.) to the lightweight bridge:
./mcplazy -connect http://127.0.0.1:8787
```

- **Security defaults**: non-loopback `-serve`/`-ui` binds require `-auth-token` (or `-allow-unauthenticated`); HTTP endpoints enforce DNS-rebinding `Host` allowlisting (loopback, IP literals, or `-allowed-hosts` for reverse-proxy domains) and Console `/api/*` enforces strict same-origin access (use `http://<IP>:<port>/ui/` on LAN); remote HTTP & bridge redirects allow same-host path redirects and `http:80 -> https:443` upgrades while blocking cross-host redirects and HTTPS downgrades.

- **Supply-Chain & Sandbox Hardening (opt-in, disabled by default for backward compatibility)**:
  - **Canonical SHA-256 Tool Pinning (`pinTools`, default `false`)**: computes deterministic SHA-256 digests over `{name, title, description, inputSchema, outputSchema, annotations}`, quarantines drifted/unpinned tools (anti-rug-pull) until explicitly approved via `-sync`, the Web Console, or `POST /api/servers/pin`, and records a 12-char `tool_hash` on every invoke event.
  - **Tool Poisoning Scanner (`blockPoisonedTools`, default `false`)**: scans tool metadata (name, title, description, `inputSchema`, `outputSchema`, `annotations`) for invisible Unicode steganography (Tags, zero-width, BiDi overrides) and prompt-injection directives; always tags warnings and fails closed when enabled.
  - **Outbound Argument DLP (`blockSecretArgs`, default `false`)**: blocks calls carrying high-confidence leaked secrets in tool arguments before waking downstream servers.
  - **OS Kernel Resource Quotas (`maxMemoryMB`, `maxProcesses`, `maxCPUPercent`, default `0` unlimited)**: enforces Windows Job Object memory, active process-tree (`maxProcesses` includes root process), and hard CPU rate caps (`JobObjectCpuRateControlInformation`), plus Linux `prlimit64(RLIMIT_AS)` memory limits and full process-group RSS sampling.
  - **Path-Jail Sandbox (`allowedPaths`) & Anti-SSRF DNS-Pinned Dialer (`blockPrivateNet`)**: blocks directory traversal (`../`) and symlink escapes before waking local servers, and blocks loopback/RFC1918/CGNAT/link-local (`169.254.169.254`)/IPv4-mapped IPv6/NAT64 SSRF & DNS-rebinding on remote HTTP servers.
  - **MCP `2026-07-28` Dual-Era Compatibility**: implements `server/discover`, `MCP-Protocol-Version: 2026-07-28` with `-32022` structured errors, and `Mcp-Method`/`Mcp-Name` mirror header validation (`-32020`) & propagation alongside full legacy `2024-11-05`–`2025-11-25` support.

- **v1.0.0 Governance, Performance & Developer Experience**:
  - **Three-State Policy & Live HITL Approval Gate (`askTools`, `approvalTimeout`)**: precedence `denyTools > askTools > allowTools`; calls matching `askTools` park cleanly and stream to the Web Console (`POST /api/approvals/decide`) for interactive Approve / Edit-Args / Deny with full cancellation & timeout safety.
  - **Single-Flight Coalescing + Write-Barrier Read Cache (`cacheTools`, `cacheTTL`)**: coalesces concurrent identical read-only tool calls and caches results in memory; any non-cached tool call, `stop_server`, or `reload_config` immediately triggers a per-server write barrier.
  - **Tamper-Evident SHA-256 Hash-Chained Audit Log (`auditLogPath`, `-audit-verify`) & Posture CLI (`-audit`)**: cryptographically chains every gateway event in append-only JSONL (`0600`) and verifies integrity offline.
  - **Virtual Scoped Profiles (`/mcp/<profile>`, `-profile`) & Code Mode TypeScript Export (`GET /api/tools/types`, `-export-types`)**: expose least-privilege virtual MCP endpoints per workflow and emit typed `.d.ts` interfaces for coding agents.

- **v1.1.0 Tri-Primitive Lazy Gateway, Rate Limiting & Observability**:
  - **Dynamic MCP Protocol Negotiation & Lazy Resources/Prompts Aggregation**: `initialize` dynamically negotiates `2024-11-05`–`2026-07-28`; `resources/list`, `resources/templates/list`, `resources/read` (`mcplazy://<server>/<uri>`), `prompts/list`, and `prompts/get` (`<server>/<prompt>`) aggregate across downstream servers lazily with profile isolation, path-jail, secret DLP/redaction, and audit logging.
  - **Per-Server Token Bucket Rate Limiter (`rateLimitPerMin`, `rateLimitBurst`)**: blocks runaway LLM loops with varying arguments at zero cold-start before waking downstream servers.
  - **Audit Log Size Rotation (`auditMaxSizeMB`) & Prometheus `/metrics`**: automatically rotates hash-chained audit logs into independently verifiable timestamped archives and exposes standard Prometheus `0.0.4` metrics on `GET /metrics`.

- **v1.2.0 Experience, Token Efficiency & MCP `2026-07-28` Hardening**:
  - **Smarter `search_tools` Recall**: CamelCase & digit-boundary splitting (`readFile` ↔ `read_file`, `getS3Object`) plus whole-word EN/ZH developer synonym matching (zero substring false positives, direct matches always win, strict multi-token AND preserved).
  - **Response JSON Trimming (`stripFields`, `maxArrayItems`)**: strips noisy metadata fields and caps huge arrays inside MCP `content[].text`, `structuredContent`, and `resources/read` `contents[].text` before spillover; resource spillovers emit spec-compliant `{"contents":[...]}` envelopes.
  - **MCP `2026-07-28` Interop Polish**: handles HTTP `404` + `-32601` unimplemented methods without killing sessions or tripping breakers (while `5xx` still trips breakers), validates `Mcp-Name` across `tools/call`, `prompts/get`, and `resources/read` (with RFC 2047 decoding), and cross-checks `MCP-Protocol-Version` against `params._meta`.

## Exposed Meta-Tools

| Tool | Starts Downstream? | Purpose |
|---|---|---|
| `list_servers` | No | List configured servers, transports (`stdio`/`http`), states, circuit states, `keepWarm` flags, and cached tool counts |
| `search_tools` | Auto-discovers uncached servers once (then stops idle non-`keepWarm` servers) | Strict multi-term AND + IDF-weighted keyword search over `tools_cache.json`, optional `inputSchema` |
| `invoke_tool` | Yes (after pre-flight schema, loop & policy checks) | Proxy `tools/call` with circuit breaker, secret redaction, and oversized output spillover |
| `stop_server` | No | Immediately stop a running server (or `*` for all) and reset its circuit breaker |
| `reload_config` | No | Hot-reload `config.json` (or send `SIGHUP` on Unix) without restarting the gateway |
| `gateway_stats` | No | Process states, circuit breaker status, RSS memory (`memory_mb`), guard counters, and estimated context tokens saved |

## Testing

```bash
go test -v -race ./...
```

All tests use self-bootstrapped Go mock servers (`TestHelperProcess` and `httptest.NewServer`) with zero external runtime dependencies.
