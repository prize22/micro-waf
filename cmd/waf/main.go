// Command waf is the Micro-WAF entry point.
//
// Stage 1: strict loading and validation of the YAML configuration.
// Stage 3: -serve starts the HTTP reverse-proxy data path (no TLS/ACME yet;
// Stage 4 adds TLS/ACME wiring, graceful shutdown hardening, and packaging).
package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/prize22/micro-waf/internal/config"
	"github.com/prize22/micro-waf/internal/logger"
	"github.com/prize22/micro-waf/internal/proxy"
)

func main() {
	configPath := flag.String("config", "policies/default.yaml", "path to the WAF YAML configuration")
	serve := flag.Bool("serve", false, "start the HTTP proxy data path (Stage 3; TLS/ACME deferred to Stage 4)")
	logFile := flag.String("log-file", "", "optional JSON log file path (stdout is always used)")
	flag.Parse()

	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "waf: %v\n", err)
		os.Exit(1)
	}

	lg, lf, err := logger.NewWithFile(*logFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "waf: log file: %v\n", err)
		os.Exit(1)
	}
	if lf != nil {
		defer lf.Close()
	}

	if !*serve {
		fmt.Println("waf: configuration OK")
		fmt.Printf("  default mode:    %s\n", cfg.ResolvedDefaultMode())
		fmt.Printf("  trusted proxies: %d CIDR(s)\n", len(cfg.TrustedProxies))
		fmt.Printf("  policies:        %d (%d rule(s))\n", len(cfg.Policies), cfg.RuleCount())
		fmt.Printf("  routes:          %d\n", len(cfg.Routes))
		for i := range cfg.Routes {
			rt := &cfg.Routes[i]
			fmt.Printf("    - host=%-20s prefix=%-6q mode=%-7s upstreams=%d max_body=%d\n",
				rt.Host, rt.PathPrefix, cfg.EffectiveMode(rt), len(rt.Upstreams), rt.EffectiveMaxBodyBytes())
		}
		return
	}

	mgr, err := proxy.NewManager(*configPath, lg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "waf: %v\n", err)
		os.Exit(1)
	}
	h := proxy.NewHandler(mgr)

	srv := &http.Server{
		Addr:              cfg.Server.HTTPListen,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	// Hot reload on SIGHUP.
	sighup := make(chan os.Signal, 1)
	signal.Notify(sighup, syscall.SIGHUP)
	go func() {
		for range sighup {
			if err := mgr.Reload(); err != nil {
				lg.Log(logger.Event{Action: "reload_failed", Error: err.Error(), StatusCode: 0})
				continue
			}
			lg.Log(logger.Event{Action: "reload_ok", StatusCode: 0})
		}
	}()

	// Graceful shutdown on SIGINT/SIGTERM.
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-stop
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	lg.Log(logger.Event{Action: "server_start", StatusCode: 0, Host: cfg.Server.HTTPListen})
	fmt.Fprintf(os.Stderr, "waf: listening on %s (http, Stage 3; TLS/ACME in Stage 4)\n", cfg.Server.HTTPListen)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		fmt.Fprintf(os.Stderr, "waf: server: %v\n", err)
		os.Exit(1)
	}
	lg.Log(logger.Event{Action: "server_stop", StatusCode: 0})
}
