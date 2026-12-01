# mcplazy

A zero-dependency Go lazy-loading MCP (Model Context Protocol) stdio gateway.

Solves two problems when local AI agents mount multiple MCP servers:
1. **Context token bloat** — exposes only 5 lightweight meta-tools (`list_servers`, `search_tools`, `invoke_tool`, `stop_server`, `gateway_stats`) to the upstream client instead of dumping every downstream tool schema upfront.
2. **Idle process memory waste** — keeps downstream MCP servers at **0 processes / 0 MB** when idle, cold-starting on demand and reaping after an idle timeout (including child process trees spawned by `npx`/`uvx`).

## Install / Build

```bash
go install github.com/r3379722985-arch/mcplazy/cmd/mcplazy@latest
```

Or build from source:

```bash
go build -trimpath -ldflags="-s -w" -o mcplazy ./cmd/mcplazy
```

## Quick Start

1. Copy and edit the config (supports per-server `allowTools` / `denyTools` glob patterns):

```bash
cp config.example.json config.json
```

2. Validate config and server executables:

```bash
./mcplazy -config config.json -check
```

3. (Optional) Pre-warm the local tool index cache once, then shut all servers back down:

```bash
./mcplazy -config config.json -sync
```

4. Point your MCP client to run `mcplazy -config /path/to/config.json` over stdio.

## Exposed Meta-Tools

| Tool | Starts Downstream? | Purpose |
|---|---|---|
| `list_servers` | No | List configured servers, states, and cached tool counts |
| `search_tools` | Only on `refresh: true` or uncached `server` | Keyword search over `tools_cache.json`, optional `inputSchema` |
| `invoke_tool` | Yes (cold-start & reuse) | Proxy `tools/call` to target server and tool (enforces allow/deny policy) |
| `stop_server` | No | Immediately stop a running server (or `*` for all) to free memory |
| `gateway_stats` | No | Process states, cold-start/reap counters, estimated token savings |

## Testing

```bash
go test -v -race ./...
```

All tests use a self-bootstrapped Go mock MCP subprocess (`TestHelperProcess`) with zero external runtime dependencies.
