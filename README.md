# mcplazy

A zero-dependency Go lazy-loading MCP (Model Context Protocol) stdio gateway.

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
   - **Process governance**: `maxRunningServers` (LRU cap), `idleTimeout`, `keepWarm`, `maxConcurrent`
   - **Fault tolerance**: `circuitThreshold` (default `3`, `-1` disables), `circuitCooldown` (default `30s`)
   - **Safety & context guard**: `allowTools`/`denyTools`, `validateArgs` (default `true`, zero-cold-start JSON Schema subset validator supporting `type`/`required`/`properties`/`patternProperties`/`additionalProperties`/`enum`/`const`/`nullable`/`allOf`/`anyOf`/`oneOf`/local `$ref`; unsupported keywords fail open), `loopThreshold`/`loopWindow` (agent identical-call loop detector), `inheritEnv: false` & `${VAR:-default}` env interpolation, `redactSecrets` (default `true`), `maxResultBytes` (default `65536`, spills full oversized JSON including `structuredContent` to `spillDir` and returns a compact text preview)

```bash
cp config.example.json config.json
```

2. Validate config and server executables:

```bash
./mcplazy -config config.json -check
```

3. (Optional) Pre-warm the local tool index cache once, then shut servers back down:

```bash
./mcplazy -config config.json -sync
```

4. Point your MCP client to run `mcplazy -config /path/to/config.json` over stdio.

## Exposed Meta-Tools

| Tool | Starts Downstream? | Purpose |
|---|---|---|
| `list_servers` | No | List configured servers, states, `keepWarm` flags, and cached tool counts |
| `search_tools` | Auto-discovers uncached servers once (then stops idle non-`keepWarm` servers) | Strict multi-term AND + IDF-weighted keyword search over `tools_cache.json`, optional `inputSchema` |
| `invoke_tool` | Yes (after pre-flight schema & policy checks) | Proxy `tools/call` with circuit breaker, secret redaction, and oversized output spillover |
| `stop_server` | No | Immediately stop a running server (or `*` for all) and reset its circuit breaker |
| `reload_config` | No | Hot-reload `config.json` (or send `SIGHUP` on Unix) without restarting the gateway |
| `gateway_stats` | No | Process states, circuit breaker status, RSS memory (`memory_mb`), guard counters, and estimated context tokens saved |

## Testing

```bash
go test -v -race ./...
```

All tests use a self-bootstrapped Go mock MCP subprocess (`TestHelperProcess`) with zero external runtime dependencies.
