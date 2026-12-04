package pool

import (
	"context"
	"encoding/json"
	"io"

	"github.com/r3379722985-arch/mcplazy/internal/config"
)

// Client abstracts a live downstream MCP connection (either local stdio subprocess or remote Streamable HTTP).
type Client interface {
	Call(ctx context.Context, method string, params any) (json.RawMessage, error)
	Notify(method string, params any) error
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
