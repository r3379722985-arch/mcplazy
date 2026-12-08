package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"

	"github.com/r3379722985-arch/mcplazy/internal/config"
	"github.com/r3379722985-arch/mcplazy/internal/gateway"
	"github.com/r3379722985-arch/mcplazy/internal/guard"
)

func main() {
	os.Exit(run())
}

func run() int {
	cfgPath := flag.String("config", "config.json", "Path to mcplazy JSON config file")
	initConfig := flag.Bool("init", false, "Generate a starter config.json at -config path (never overwrites existing) and exit")
	checkOnly := flag.Bool("check", false, "Validate config and verify server executables/URLs, then exit")
	syncOnly := flag.Bool("sync", false, "Warm up tools_cache.json from all configured servers and exit")
	serveAddr := flag.String("serve", "", "Run as shared Streamable HTTP daemon on host:port (e.g. 127.0.0.1:8787)")
	connectURL := flag.String("connect", "", "Bridge stdio MCP client to a running mcplazy HTTP daemon (e.g. http://127.0.0.1:8787)")
	uiAddr := flag.String("ui", "", "Expose embedded Web Console on host:port alongside stdio mode (e.g. 127.0.0.1:8788)")
	noUI := flag.Bool("no-ui", false, "Disable embedded Web Console (/ui and /api/*) when running in -serve mode")
	openUI := flag.Bool("open", false, "Automatically open the Web Console in default browser on startup (-serve or -ui)")
	authToken := flag.String("auth-token", "", "Optional Bearer token for -serve / -connect / -ui (falls back to MCPLAZY_AUTH_TOKEN)")
	allowUnauth := flag.Bool("allow-unauthenticated", false, "Explicitly allow binding -serve or -ui to a non-loopback address without -auth-token")
	allowedHostsRaw := flag.String("allowed-hosts", "", "Optional comma-separated extra allowed Host headers for reverse-proxy domains (e.g. mcp.example.com)")
	profileName := flag.String("profile", "", "Optional virtual profile name for stdio mode or -export-types")
	auditMode := flag.Bool("audit", false, "Run offline security posture audit on config & cached tools, then exit")
	auditVerifyPath := flag.String("audit-verify", "", "Verify SHA-256 hash-chain integrity of an audit JSONL log file and exit")
	exportTypes := flag.Bool("export-types", false, "Emit Code Mode TypeScript (.d.ts) definitions for cached tools and exit")
	showVersion := flag.Bool("version", false, "Print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("%s %s\n", gateway.ServerName, gateway.ServerVersion)
		return 0
	}

	if verifyPath := strings.TrimSpace(*auditVerifyPath); verifyPath != "" {
		rep, err := guard.VerifyAuditLog(verifyPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[FAIL] audit-verify: %v\n", err)
			return 1
		}
		if !rep.Valid {
			fmt.Fprintf(os.Stderr, "[FAIL] audit-verify: %s (verified %d entries before line %d)\n", rep.Error, rep.Entries, rep.CorruptedLine)
			return 1
		}
		fmt.Printf("[OK] audit log verified: %d entries, tip=%s\n", rep.Entries, rep.TipHash)
		return 0
	}

	if *initConfig {
		if *serveAddr != "" || *connectURL != "" || *uiAddr != "" || *checkOnly || *syncOnly || *auditMode || *exportTypes || strings.TrimSpace(*profileName) != "" {
			fmt.Fprintln(os.Stderr, "mcplazy: -init creates a starter config and exits; do not combine with runtime or inspection flags")
			return 1
		}
		if err := config.WriteStarterConfig(*cfgPath); err != nil {
			fmt.Fprintf(os.Stderr, "mcplazy init: %v\n", err)
			return 1
		}
		qCfg := quoteFlagArg(*cfgPath)
		fmt.Fprintf(os.Stderr, "created starter config: %s\n", *cfgPath)
		fmt.Fprintf(os.Stderr, "next steps:\n  mcplazy -config %s -check\n  mcplazy -config %s -serve 127.0.0.1:8787 -open\n", qCfg, qCfg)
		return 0
	}

	token := *authToken
	if token == "" {
		token = os.Getenv("MCPLAZY_AUTH_TOKEN")
	}

	if *serveAddr != "" && *connectURL != "" {
		fmt.Fprintln(os.Stderr, "mcplazy: -serve and -connect cannot be used together")
		return 1
	}
	if *serveAddr != "" && *uiAddr != "" {
		fmt.Fprintln(os.Stderr, "mcplazy: -serve already serves the Web Console at /ui; do not combine with -ui")
		return 1
	}
	if *connectURL != "" && *uiAddr != "" {
		fmt.Fprintln(os.Stderr, "mcplazy: -connect bridge mode does not host a local -ui server")
		return 1
	}
	if *serveAddr != "" && strings.TrimSpace(*profileName) != "" {
		fmt.Fprintln(os.Stderr, "mcplazy: -serve hosts all profiles at /mcp/<profile>; do not combine with -profile")
		return 1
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
			return 1
		}
		return 0
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			hint := fmt.Sprintf("config file %q not found — run `mcplazy -init -config %s` to generate a starter config, or pass `-config <path>`", *cfgPath, quoteFlagArg(*cfgPath))
			if *checkOnly {
				fmt.Fprintf(os.Stderr, "[FAIL] %-16s %s\n", "config", hint)
			} else {
				fmt.Fprintf(os.Stderr, "mcplazy: %s\n", hint)
			}
			return 1
		}
		if *checkOnly {
			fmt.Fprintf(os.Stderr, "[FAIL] %-16s %v\n", "config", err)
		} else {
			fmt.Fprintf(os.Stderr, "mcplazy: %v\n", err)
		}
		return 1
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
			return 1
		}
		return 0
	}

	gw := gateway.NewWithConfigPath(cfg, *cfgPath, os.Stderr)
	defer gw.Close()

	if *auditMode {
		rep := gateway.RunSecurityAudit(cfg, gw.Catalog())
		fmt.Printf("mcplazy %s security audit: %d server(s), %d cached tool(s) | high=%d medium=%d info=%d\n",
			gateway.ServerVersion, rep.ServersChecked, rep.ToolsChecked, rep.HighCount, rep.MediumCount, rep.InfoCount)
		for _, f := range rep.Findings {
			target := f.Server
			if f.Tool != "" {
				target += "." + f.Tool
			}
			if target == "" {
				target = "global"
			}
			fmt.Printf("[%s] %-22s %-26s %s\n", strings.ToUpper(f.Severity), target, f.Code, f.Message)
		}
		if rep.HighCount > 0 {
			return 1
		}
		return 0
	}

	if *exportTypes {
		dts, err := gw.ExportTypeScript("", *profileName)
		if err != nil {
			fmt.Fprintf(os.Stderr, "mcplazy export-types: %v\n", err)
			return 1
		}
		fmt.Print(dts)
		return 0
	}

	if *syncOnly {
		counts, err := gw.SyncAll(ctx)
		for _, srv := range gw.Pool().ServerNames() {
			if n, ok := counts[srv]; ok {
				fmt.Fprintf(os.Stderr, "synced %-16s %d tools\n", srv, n)
			}
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "mcplazy sync warning: %v\n", err)
			return 1
		}
		return 0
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

	var allowedHosts []string
	if raw := strings.TrimSpace(*allowedHostsRaw); raw != "" {
		for _, part := range strings.Split(raw, ",") {
			if h := strings.TrimSpace(part); h != "" {
				allowedHosts = append(allowedHosts, h)
			}
		}
	}

	if *serveAddr != "" {
		if token == "" && !gateway.IsLoopbackAddr(*serveAddr) {
			if !*allowUnauth {
				fmt.Fprintf(os.Stderr, "mcplazy: refusing to bind to non-loopback address %q without -auth-token (set -auth-token / MCPLAZY_AUTH_TOKEN, or pass -allow-unauthenticated to override)\n", *serveAddr)
				return 1
			}
			fmt.Fprintf(os.Stderr, "mcplazy warning: binding to non-loopback address %q without -auth-token (-allow-unauthenticated)\n", *serveAddr)
		}
		opts := gateway.HTTPOptions{
			AuthToken:    token,
			DisableUI:    *noUI,
			AllowedHosts: allowedHosts,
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
			return 1
		}
		return 0
	}

	var uiWG sync.WaitGroup
	uiCtx, uiCancel := context.WithCancel(ctx)
	defer uiCancel()
	if *uiAddr != "" {
		if token == "" && !gateway.IsLoopbackAddr(*uiAddr) {
			if !*allowUnauth {
				fmt.Fprintf(os.Stderr, "mcplazy: refusing to bind console to non-loopback address %q without -auth-token (set -auth-token / MCPLAZY_AUTH_TOKEN, or pass -allow-unauthenticated to override)\n", *uiAddr)
				return 1
			}
			fmt.Fprintf(os.Stderr, "mcplazy warning: binding console to non-loopback address %q without -auth-token (-allow-unauthenticated)\n", *uiAddr)
		}
		uiWG.Add(1)
		go func() {
			defer uiWG.Done()
			opts := gateway.HTTPOptions{
				AuthToken:    token,
				AllowedHosts: allowedHosts,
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

	stdioCtx := ctx
	if pName := strings.TrimSpace(*profileName); pName != "" {
		if !gw.HasProfile(pName) {
			fmt.Fprintf(os.Stderr, "mcplazy: unknown profile %q\n", pName)
			uiCancel()
			uiWG.Wait()
			return 1
		}
		stdioCtx = gateway.WithProfile(ctx, pName)
	}
	stdioErr := gw.ServeStdio(stdioCtx, os.Stdin, os.Stdout)
	uiCancel()
	uiWG.Wait()
	if stdioErr != nil && ctx.Err() == nil {
		fmt.Fprintf(os.Stderr, "mcplazy: %v\n", stdioErr)
		return 1
	}
	return 0
}

func quoteFlagArg(s string) string {
	if strings.ContainsAny(s, " \t\"") {
		return fmt.Sprintf("%q", s)
	}
	return s
}
