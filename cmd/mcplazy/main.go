package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/r3379722985-arch/mcplazy/internal/config"
	"github.com/r3379722985-arch/mcplazy/internal/gateway"
)

func main() {
	cfgPath := flag.String("config", "config.json", "Path to mcplazy JSON config file")
	checkOnly := flag.Bool("check", false, "Validate config and verify server executables, then exit")
	syncOnly := flag.Bool("sync", false, "Warm up tools_cache.json from all configured servers and exit")
	showVersion := flag.Bool("version", false, "Print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("%s %s\n", gateway.ServerName, gateway.ServerVersion)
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

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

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

	if err := gw.ServeStdio(ctx, os.Stdin, os.Stdout); err != nil && ctx.Err() == nil {
		fmt.Fprintf(os.Stderr, "mcplazy: %v\n", err)
		os.Exit(1)
	}
}
