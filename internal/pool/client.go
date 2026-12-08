package pool

import (
	"bytes"
	"context"
	"encoding/json"
	"io"

	"github.com/r3379722985-arch/mcplazy/internal/config"
)

// ServerCapabilities records MCP capabilities advertised by a downstream server during initialize.
type ServerCapabilities struct {
	Tools     bool
	Resources bool
	Prompts   bool
}

func parseServerCapabilities(initResult json.RawMessage) ServerCapabilities {
	var out struct {
		Capabilities map[string]json.RawMessage `json:"capabilities"`
	}
	if err := json.Unmarshal(initResult, &out); err != nil || len(out.Capabilities) == 0 {
		return ServerCapabilities{}
	}
	hasCap := func(key string) bool {
		raw, ok := out.Capabilities[key]
		if !ok {
			return false
		}
		trimmed := bytes.TrimSpace(raw)
		return len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) && !bytes.Equal(trimmed, []byte("false"))
	}
	return ServerCapabilities{
		Tools:     hasCap("tools"),
		Resources: hasCap("resources"),
		Prompts:   hasCap("prompts"),
	}
}

// Client abstracts a live downstream MCP connection (either local stdio subprocess or remote Streamable HTTP).
type Client interface {
	Call(ctx context.Context, method string, params any) (json.RawMessage, error)
	Notify(method string, params any) error
	Capabilities() ServerCapabilities
	Done() <-chan struct{}
	Alive() bool
	MemoryBytes() uint64
	ClosedByGateway() bool
	Close()
}

// StartClient opens a downstream MCP client using either Streamable HTTP or local stdio.
func StartClient(ctx context.Context, name string, cfg config.ServerConfig, stderrSink io.Writer) (Client, error) {
	if cfg.IsRemote() {
		return StartHTTPClient(ctx, name, cfg, stderrSink)
	}
	return StartProcess(ctx, name, cfg, stderrSink)
}
