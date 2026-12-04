package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"github.com/r3379722985-arch/mcplazy/internal/config"
	"github.com/r3379722985-arch/mcplazy/internal/gateway"
)

func main() {
	cfgPath := flag.String("config", "config.json", "Path to mcplazy JSON config file")
	checkOnly := flag.Bool("check", false, "Validate config and verify server executables/URLs, then exit")
	syncOnly := flag.Bool("sync", false, "Warm up tools_cache.json from all configured servers and exit")
	serveAddr := flag.String("serve", "", "Run as shared Streamable HTTP daemon on host:port (e.g. 127.0.0.1:8787)")
	connectURL := flag.String("connect", "", "Bridge stdio MCP client to a running mcplazy HTTP daemon (e.g. http://127.0.0.1:8787)")
	uiAddr := flag.String("ui", "", "Expose embedded Web Console on host:port alongside stdio mode (e.g. 127.0.0.1:8788)")
	noUI := flag.Bool("no-ui", false, "Disable embedded Web Console (/ui and /api/*) when running in -serve mode")
	openUI := flag.Bool("open", false, "Automatically open the Web Console in default browser on startup (-serve or -ui)")
	authToken := flag.String("auth-token", "", "Optional Bearer token for -serve / -connect / -ui (falls back to MCPLAZY_AUTH_TOKEN)")
	allowUnauth := flag.Bool("allow-unauthenticated", false, "Explicitly allow binding -serve or -ui to a non-loopback address without -auth-token")
	showVersion := flag.Bool("version", false, "Print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("%s %s\n", gateway.ServerName, gateway.ServerVersion)
		return
	}

	token := *authToken
	if token == "" {
		token = os.Getenv("MCPLAZY_AUTH_TOKEN")
	}

	if *serveAddr != "" && *connectURL != "" {
		fmt.Fprintln(os.Stderr, "mcplazy: -serve and -connect cannot be used together")
		os.Exit(1)
	}
	if *serveAddr != "" && *uiAddr != "" {
		fmt.Fprintln(os.Stderr, "mcplazy: -serve already serves the Web Console at /ui; do not combine with -ui")
		os.Exit(1)
	}
	if *connectURL != "" && *uiAddr != "" {
		fmt.Fprintln(os.Stderr, "mcplazy: -connect bridge mode does not host a local -ui server")
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Lightweight stdio-to-HTTP bridge mode (does not require local config.json).
	if *connectURL != "" {
		err := gateway.ServeBridge(ctx, os.Stdin, os.Stdout, gateway.BridgeOptions{
			Endpoint:  *connectURL,
			AuthToken: token,
		})
		if err != nil && ctx.Err() == nil {
			fmt.Fprintf(os.Stderr, "mcplazy bridge: %v\n", err)
			os.Exit(1)
		}
		return
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		if *checkOnly {
			fmt.Fprintf(os.Stderr, "[FAIL] %-16s %v\n", "config", err)
		} else {
			fmt.Fprintf(os.Stderr, "mcplazy: %v\n", err)
		}
		os.Exit(1)
	}

	if *checkOnly {
		results := cfg.Check()
		failed := false
		for _, r := range results {
			if r.OK {
				fmt.Fprintf(os.Stderr, "[OK]   %-16s %s\n", r.Server, r.Path)
			} else {
				fmt.Fprintf(os.Stderr, "[FAIL] %-16s %s\n", r.Server, r.Error)
				failed = true
			}
		}
		if failed {
			os.Exit(1)
		}
		return
	}

	gw := gateway.NewWithConfigPath(cfg, *cfgPath, os.Stderr)
	defer gw.Close()

	if *syncOnly {
		counts, err := gw.SyncAll(ctx)
		for _, srv := range gw.Pool().ServerNames() {
			if n, ok := counts[srv]; ok {
				fmt.Fprintf(os.Stderr, "synced %-16s %d tools\n", srv, n)
			}
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "mcplazy sync warning: %v\n", err)
			os.Exit(1)
		}
		return
	}

	// Support SIGHUP hot-reload on Unix systems.
	hupCh := make(chan os.Signal, 1)
	signal.Notify(hupCh, syscall.SIGHUP)
	defer signal.Stop(hupCh)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-hupCh:
				added, updated, removed, rErr := gw.ReloadConfig("")
				if rErr != nil {
					fmt.Fprintf(os.Stderr, "mcplazy reload failed: %v\n", rErr)
				} else {
					fmt.Fprintf(os.Stderr, "mcplazy reloaded (added=%v updated=%v removed=%v)\n", added, updated, removed)
				}
			}
		}
	}()

	if *serveAddr != "" {
		if token == "" && !gateway.IsLoopbackAddr(*serveAddr) {
			if !*allowUnauth {
				fmt.Fprintf(os.Stderr, "mcplazy: refusing to bind to non-loopback address %q without -auth-token (set -auth-token / MCPLAZY_AUTH_TOKEN, or pass -allow-unauthenticated to override)\n", *serveAddr)
				os.Exit(1)
			}
			fmt.Fprintf(os.Stderr, "mcplazy warning: binding to non-loopback address %q without -auth-token (-allow-unauthenticated)\n", *serveAddr)
		}
		opts := gateway.HTTPOptions{
			AuthToken: token,
			DisableUI: *noUI,
			OnListen: func(bound string) {
				if *noUI {
					fmt.Fprintf(os.Stderr, "mcplazy %s listening on http://%s/mcp\n", gateway.ServerVersion, bound)
				} else {
					uiURL := formatConsoleURL(bound)
					fmt.Fprintf(os.Stderr, "mcplazy %s listening on http://%s/mcp (console: %s)\n", gateway.ServerVersion, bound, uiURL)
					if *openUI {
						if err := openBrowser(uiURL); err != nil {
							fmt.Fprintf(os.Stderr, "mcplazy warning: failed to open browser: %v\n", err)
						}
					}
				}
			},
		}
		if err := gw.ServeHTTP(ctx, *serveAddr, opts); err != nil && ctx.Err() == nil {
			fmt.Fprintf(os.Stderr, "mcplazy http: %v\n", err)
			os.Exit(1)
		}
		return
	}

	var uiWG sync.WaitGroup
	uiCtx, uiCancel := context.WithCancel(ctx)
	if *uiAddr != "" {
		if token == "" && !gateway.IsLoopbackAddr(*uiAddr) {
			if !*allowUnauth {
				fmt.Fprintf(os.Stderr, "mcplazy: refusing to bind console to non-loopback address %q without -auth-token (set -auth-token / MCPLAZY_AUTH_TOKEN, or pass -allow-unauthenticated to override)\n", *uiAddr)
				os.Exit(1)
			}
			fmt.Fprintf(os.Stderr, "mcplazy warning: binding console to non-loopback address %q without -auth-token (-allow-unauthenticated)\n", *uiAddr)
		}
		uiWG.Add(1)
		go func() {
			defer uiWG.Done()
			opts := gateway.HTTPOptions{
				AuthToken: token,
				OnListen: func(bound string) {
					uiURL := formatConsoleURL(bound)
					fmt.Fprintf(os.Stderr, "mcplazy %s console listening on %s\n", gateway.ServerVersion, uiURL)
					if *openUI {
						if err := openBrowser(uiURL); err != nil {
							fmt.Fprintf(os.Stderr, "mcplazy warning: failed to open browser: %v\n", err)
						}
					}
				},
			}
			if err := gw.ServeUI(uiCtx, *uiAddr, opts); err != nil && uiCtx.Err() == nil {
				fmt.Fprintf(os.Stderr, "mcplazy ui: %v\n", err)
			}
		}()
	}

	stdioErr := gw.ServeStdio(ctx, os.Stdin, os.Stdout)
	uiCancel()
	uiWG.Wait()
	if stdioErr != nil && ctx.Err() == nil {
		fmt.Fprintf(os.Stderr, "mcplazy: %v\n", stdioErr)
		os.Exit(1)
	}
}
