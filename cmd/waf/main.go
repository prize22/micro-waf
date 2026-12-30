// Command waf is the Micro-WAF entry point.
//
// Stage 4: serves HTTP/HTTPS data plane, optional admin endpoints, SIGHUP
// reload+log reopen, and graceful shutdown. TLS/ACME are optional; for
// CDN/LB-terminated TLS use tls.mode: disabled and trusted_proxies.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/acme/autocert"

	"github.com/prize22/micro-waf/internal/config"
	"github.com/prize22/micro-waf/internal/logger"
	"github.com/prize22/micro-waf/internal/proxy"
	"github.com/prize22/micro-waf/internal/rules"
)

func main() {
	configPath := flag.String("config", "policies/default.yaml", "path to the WAF YAML configuration")
	serve := flag.Bool("serve", false, "start the proxy data path")
	logFile := flag.String("log-file", "", "optional JSON log file path (stdout is always used)")
	adminListen := flag.String("admin-listen", "", "optional admin listen address for /healthz,/readyz,/metrics (overrides config)")
	snippetIn := flag.String("snippet-in", "", "optional JSON findings file to render as a scoped YAML rule snippet (no serve)")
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
	_ = lf
	defer lg.Close()

	if strings.TrimSpace(*snippetIn) != "" {
		if err := renderSnippet(*snippetIn); err != nil {
			fmt.Fprintf(os.Stderr, "waf: %v\n", err)
			os.Exit(1)
		}
		return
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

	// Admin server (internal only).
	adminAddr := strings.TrimSpace(*adminListen)
	if adminAddr == "" {
		adminAddr = strings.TrimSpace(cfg.Server.AdminListen)
	}
	var adminSrv *http.Server
	if adminAddr != "" {
		adminSrv = &http.Server{Addr: adminAddr, Handler: newAdminHandler(mgr), ReadHeaderTimeout: 5 * time.Second}
		go func() {
			lg.Log(logger.Event{Action: "admin_start", Host: adminAddr})
			if err := adminSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				lg.Log(logger.Event{Action: "admin_error", Error: err.Error(), StatusCode: 500})
			}
		}()
	}

	tlsMode := effectiveTLSMode(&cfg.Server)
	httpsListen := strings.TrimSpace(cfg.Server.HTTPSListen)
	redirect := cfg.Server.RedirectHTTPToHTTPS

	// Optional HTTPS server.
	var httpsSrv *http.Server
	var acmeMgr *autocert.Manager
	if tlsMode != "disabled" && httpsListen != "" {
		tlsCfg, mgrACME, err := buildTLSConfig(&cfg.Server, cfg.Routes)
		if err != nil {
			fmt.Fprintf(os.Stderr, "waf: tls: %v\n", err)
			os.Exit(1)
		}
		acmeMgr = mgrACME
		httpsSrv = &http.Server{
			Addr:              httpsListen,
			Handler:           h,
			TLSConfig:         tlsCfg,
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      60 * time.Second,
			IdleTimeout:       120 * time.Second,
		}
	}

	// HTTP server (data plane). If redirect is enabled, serve redirects only.
	httpHandler := http.Handler(h)
	if redirect && httpsListen != "" && tlsMode != "disabled" {
		httpHandler = redirectHandler(httpsListen)
	}
	// Allow ACME HTTP-01 challenges on :80 when ACME is enabled.
	if acmeMgr != nil {
		httpHandler = acmeMgr.HTTPHandler(httpHandler)
	}
	httpSrv := &http.Server{
		Addr:              cfg.Server.HTTPListen,
		Handler:           httpHandler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	// SIGHUP: reopen log file (logrotate friendly) + reload config atomically.
	// Manual TLS cert/key files are also re-validated on reload so missing/
	// unreadable/invalid key material fails loudly without swapping runtime.
	sighup := make(chan os.Signal, 1)
	signal.Notify(sighup, syscall.SIGHUP)
	go func() {
		for range sighup {
			if err := lg.Reopen(); err != nil {
				lg.Log(logger.Event{Action: "log_reopen_failed", Error: err.Error(), StatusCode: 500})
			} else {
				lg.Log(logger.Event{Action: "log_reopen_ok"})
			}
			if err := validateManualTLSOnReload(*configPath); err != nil {
				lg.Log(logger.Event{Action: "reload_failed", Error: "tls: " + err.Error(), StatusCode: 500})
				continue
			}
			if err := mgr.Reload(); err != nil {
				lg.Log(logger.Event{Action: "reload_failed", Error: err.Error(), StatusCode: 500})
				continue
			}
			lg.Log(logger.Event{Action: "reload_ok"})
		}
	}()

	// Graceful shutdown.
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-stop
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		lg.Log(logger.Event{Action: "shutdown_start"})
		if httpsSrv != nil {
			_ = httpsSrv.Shutdown(ctx)
		}
		_ = httpSrv.Shutdown(ctx)
		if adminSrv != nil {
			_ = adminSrv.Shutdown(ctx)
		}
	}()

	errCh := make(chan error, 2)
	go func() {
		lg.Log(logger.Event{Action: "server_start", Host: cfg.Server.HTTPListen})
		fmt.Fprintf(os.Stderr, "waf: listening http on %s\n", cfg.Server.HTTPListen)
		errCh <- httpSrv.ListenAndServe()
	}()

	if httpsSrv != nil {
		go func() {
			lg.Log(logger.Event{Action: "server_start_tls", Host: httpsListen})
			fmt.Fprintf(os.Stderr, "waf: listening https on %s (mode=%s)\n", httpsListen, tlsMode)
			// For ACME, cert/key args are empty; TLSConfig handles it.
			if acmeMgr != nil {
				errCh <- httpsSrv.ListenAndServeTLS("", "")
				return
			}
			errCh <- httpsSrv.ListenAndServeTLS(certFile(&cfg.Server), keyFile(&cfg.Server))
		}()
	}

	for i := 0; i < 1+boolToInt(httpsSrv != nil); i++ {
		err := <-errCh
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintf(os.Stderr, "waf: server: %v\n", err)
			os.Exit(1)
		}
	}
	lg.Log(logger.Event{Action: "server_stop"})
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func effectiveTLSMode(s *config.ServerConfig) string {
	mode := strings.ToLower(strings.TrimSpace(s.TLS.Mode))
	if mode != "" {
		return mode
	}
	acmeEnabled := (s.TLS.ACME != nil && s.TLS.ACME.Enabled) || (s.ACME != nil && s.ACME.Enabled)
	if acmeEnabled {
		return "acme"
	}
	if certFile(s) != "" || keyFile(s) != "" {
		return "manual"
	}
	return "disabled"
}

func certFile(s *config.ServerConfig) string {
	if s.TLS.CertFile != "" {
		return s.TLS.CertFile
	}
	return s.TLSCertFile
}
func keyFile(s *config.ServerConfig) string {
	if s.TLS.KeyFile != "" {
		return s.TLS.KeyFile
	}
	return s.TLSKeyFile
}

func acmeConfig(s *config.ServerConfig) *config.ACMEConfig {
	if s.TLS.ACME != nil {
		return s.TLS.ACME
	}
	return s.ACME
}

func validateManualTLSOnReload(configPath string) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}
	if effectiveTLSMode(&cfg.Server) != "manual" {
		return nil
	}
	cf, kf := certFile(&cfg.Server), keyFile(&cfg.Server)
	if _, err := tls.LoadX509KeyPair(cf, kf); err != nil {
		return fmt.Errorf("load manual cert/key (%s, %s): %w", cf, kf, err)
	}
	return nil
}

func buildTLSConfig(s *config.ServerConfig, routes []config.Route) (*tls.Config, *autocert.Manager, error) {
	mode := effectiveTLSMode(s)
	switch mode {
	case "manual":
		cf, kf := certFile(s), keyFile(s)
		// Fail loudly on missing/unreadable cert/key at startup (Stage 4 requirement).
		cert, err := tls.LoadX509KeyPair(cf, kf)
		if err != nil {
			return nil, nil, fmt.Errorf("load manual cert/key (%s, %s): %w", cf, kf, err)
		}
		return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}, nil, nil
	case "acme":
		ac := acmeConfig(s)
		if ac == nil || !ac.Enabled {
			return nil, nil, fmt.Errorf("acme enabled but no acme config")
		}
		hosts := acmeHosts(routes)
		if len(hosts) == 0 {
			return nil, nil, fmt.Errorf("acme requires at least one non-wildcard route host")
		}
		cacheDir := ac.CacheDir
		if cacheDir == "" {
			cacheDir = "acme-cache"
		}
		m := &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			Cache:      autocert.DirCache(cacheDir),
			HostPolicy: autocert.HostWhitelist(hosts...),
			Email:      ac.Email,
		}
		tlsCfg := m.TLSConfig()
		tlsCfg.MinVersion = tls.VersionTLS12
		return tlsCfg, m, nil
	default:
		return nil, nil, fmt.Errorf("TLS mode %q does not support HTTPS listener", mode)
	}
}

func acmeHosts(routes []config.Route) []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range routes {
		h := strings.ToLower(strings.TrimSpace(r.Host))
		if h == "" || strings.HasPrefix(h, "*.") {
			continue
		}
		if !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	return out
}

func redirectHandler(httpsListen string) http.Handler {
	// httpsListen like ":443" or "0.0.0.0:443" - we redirect to https://host[:port]/...
	_, port, _ := splitHostPortDefault(httpsListen, "443")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		// strip any existing port
		h := host
		if idx := strings.LastIndex(h, ":"); idx != -1 && !strings.Contains(h, "]") {
			h = h[:idx]
		} else if strings.HasPrefix(h, "[") {
			if end := strings.Index(h, "]"); end != -1 {
				h = h[:end+1]
			}
		}
		target := "https://" + h
		if port != "443" {
			target += ":" + port
		}
		target += r.URL.RequestURI()
		http.Redirect(w, r, target, http.StatusPermanentRedirect)
	})
}

func newAdminHandler(mgr *proxy.Manager) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if mgr == nil || mgr.Active() == nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("not ready\n"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ready\n"))
	})
	if mgr != nil && mgr.Metrics() != nil {
		mux.Handle("/metrics", mgr.Metrics().Handler())
	}
	return mux
}

func splitHostPortDefault(addr, def string) (string, string, error) {
	// best effort
	if strings.HasPrefix(addr, ":") {
		return "", strings.TrimPrefix(addr, ":"), nil
	}
	parts := strings.Split(addr, ":")
	if len(parts) == 2 {
		return parts[0], parts[1], nil
	}
	return addr, def, nil
}

func renderSnippet(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read snippet input: %w", err)
	}
	var findings []rules.Finding
	if err := json.Unmarshal(b, &findings); err != nil {
		var one rules.Finding
		if err2 := json.Unmarshal(b, &one); err2 != nil {
			return fmt.Errorf("parse findings JSON: %w", err)
		}
		findings = []rules.Finding{one}
	}
	out, err := rules.RenderSnippet(findings)
	if err != nil {
		return err
	}
	fmt.Print(out)
	return nil
}
