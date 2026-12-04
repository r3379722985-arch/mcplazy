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
# Start shared Streamable HTTP daemon (non-loopback binds require -auth-token / MCPLAZY_AUTH_TOKEN unless -allow-unauthenticated is passed)
./mcplazy -config /path/to/config.json -serve 127.0.0.1:8787 -open

# Point stdio-only clients (Claude Desktop, Cursor, etc.) to the lightweight bridge:
./mcplazy -connect http://127.0.0.1:8787
```

- **Security defaults**: non-loopback `-serve`/`-ui` binds require `-auth-token` (or `-allow-unauthenticated`); Console `/api/*` enforces strict same-origin loopback or IP-literal access (use `http://<IP>:<port>/ui/` on LAN); remote HTTP & bridge redirects allow same-host path redirects and `http:80 -> https:443` upgrades while blocking cross-host redirects and HTTPS downgrades.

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
