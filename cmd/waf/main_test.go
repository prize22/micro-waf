package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prize22/micro-waf/internal/config"
	"github.com/prize22/micro-waf/internal/logger"
	"github.com/prize22/micro-waf/internal/proxy"
)

func TestBuildTLSConfig_ManualMissingCertFailsLoudly(t *testing.T) {
	s := &config.ServerConfig{
		HTTPSListen: ":443",
		TLS: config.TLSConfig{
			Mode:     "manual",
			CertFile: "/nope/cert.pem",
			KeyFile:  "/nope/key.pem",
		},
	}
	_, _, err := buildTLSConfig(s, nil)
	if err == nil {
		t.Fatal("expected error for missing cert/key")
	}
	if !strings.Contains(err.Error(), "load manual cert/key") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestBuildTLSConfig_ManualValidCertLoads(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := writeSelfSigned(t, dir)
	s := &config.ServerConfig{
		HTTPSListen: ":443",
		TLS:         config.TLSConfig{Mode: "manual", CertFile: certPath, KeyFile: keyPath},
	}
	tlsCfg, mgr, err := buildTLSConfig(s, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if mgr != nil {
		t.Fatal("expected no autocert manager for manual mode")
	}
	if len(tlsCfg.Certificates) != 1 {
		t.Fatalf("expected 1 certificate, got %d", len(tlsCfg.Certificates))
	}
}

func TestRedirectHandler_308PreservesPathAndQuery(t *testing.T) {
	h := redirectHandler(":443")
	req := httptest.NewRequest(http.MethodGet, "http://example.com/foo/bar?x=1&y=2", nil)
	req.Host = "example.com"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	res := rec.Result()
	if res.StatusCode != http.StatusPermanentRedirect {
		t.Fatalf("status=%d want 308", res.StatusCode)
	}
	loc := res.Header.Get("Location")
	if loc != "https://example.com/foo/bar?x=1&y=2" {
		t.Fatalf("location=%q", loc)
	}
}

func TestRedirectHandler_NonDefaultPort(t *testing.T) {
	h := redirectHandler(":8443")
	req := httptest.NewRequest(http.MethodGet, "http://example.com/test", nil)
	req.Host = "example.com:8080"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if loc := rec.Result().Header.Get("Location"); loc != "https://example.com:8443/test" {
		t.Fatalf("location=%q", loc)
	}
}

func TestAdminEndpoints_HealthReadyMetrics(t *testing.T) {
	// Build a minimal manager.
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "waf.yaml")
	cfg := `
server:
  http_listen: ":8080"
routes:
  - host: app.example.com
    path_prefix: /
    upstreams:
      - url: http://127.0.0.1:3000
`
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	mgr, err := proxy.NewManager(cfgPath, logger.NewWithWriter(io.Discard))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	// touch metrics
	mgr.Metrics().IncRequests()
	mgr.Metrics().IncBlocked()

	h := newAdminHandler(mgr)
	ts := httptest.NewServer(h)
	defer ts.Close()

	// /healthz
	resp, err := http.Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatalf("healthz: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("healthz status=%d", resp.StatusCode)
	}
	resp.Body.Close()

	// /readyz
	resp, err = http.Get(ts.URL + "/readyz")
	if err != nil {
		t.Fatalf("readyz: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("readyz status=%d", resp.StatusCode)
	}
	resp.Body.Close()

	// /metrics
	resp, err = http.Get(ts.URL + "/metrics")
	if err != nil {
		t.Fatalf("metrics: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("metrics status=%d", resp.StatusCode)
	}
	b := make([]byte, 4096)
	n, _ := resp.Body.Read(b)
	resp.Body.Close()
	body := string(b[:n])
	for _, want := range []string{"micro_waf_requests_total 1", "micro_waf_blocked_total 1", "micro_waf_rate_limited_total 0"} {
		if !strings.Contains(body, want) {
			t.Fatalf("metrics missing %q in:\n%s", want, body)
		}
	}
}

func TestEffectiveTLSMode(t *testing.T) {
	if got := effectiveTLSMode(&config.ServerConfig{TLS: config.TLSConfig{Mode: "disabled"}}); got != "disabled" {
		t.Fatalf("got %s", got)
	}
	if got := effectiveTLSMode(&config.ServerConfig{TLSCertFile: "a.pem", TLSKeyFile: "b.pem"}); got != "manual" {
		t.Fatalf("got %s", got)
	}
}

func TestACMEHosts_FiltersWildcardsAndDedupes(t *testing.T) {
	routes := []config.Route{
		{Host: "app.example.com", PathPrefix: "/"},
		{Host: "*.example.com", PathPrefix: "/"},
		{Host: "app.example.com", PathPrefix: "/api"},
		{Host: "api.example.com", PathPrefix: "/"},
	}
	got := acmeHosts(routes)
	want := []string{"app.example.com", "api.example.com"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("got=%v want=%v", got, want)
	}
}

func TestBuildTLSConfig_ACMERequiresEligibleHosts(t *testing.T) {
	s := &config.ServerConfig{
		HTTPSListen: ":443",
		TLS: config.TLSConfig{
			Mode: "acme",
			ACME: &config.ACMEConfig{Enabled: true, Email: "ops@example.com", CacheDir: t.TempDir()},
		},
	}
	_, _, err := buildTLSConfig(s, []config.Route{{Host: "*.example.com", PathPrefix: "/"}})
	if err == nil {
		t.Fatal("expected error when only wildcard hosts are configured")
	}
	if !strings.Contains(err.Error(), "non-wildcard") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestBuildTLSConfig_ACMEHostPolicyScoped(t *testing.T) {
	s := &config.ServerConfig{
		HTTPSListen: ":443",
		TLS: config.TLSConfig{
			Mode: "acme",
			ACME: &config.ACMEConfig{Enabled: true, Email: "ops@example.com", CacheDir: t.TempDir()},
		},
	}
	tlsCfg, mgr, err := buildTLSConfig(s, []config.Route{{Host: "app.example.com", PathPrefix: "/"}})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if mgr == nil || tlsCfg == nil {
		t.Fatal("expected acme manager and tls config")
	}
	if err := mgr.HostPolicy(nil, "app.example.com"); err != nil {
		t.Fatalf("expected allowed host, got %v", err)
	}
	if err := mgr.HostPolicy(nil, "evil.example.com"); err == nil {
		t.Fatal("expected unknown host to be rejected")
	}
}

func TestValidateManualTLSOnReload_MissingCertFails(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "waf.yaml")
	cfg := `
server:
  http_listen: ":80"
  https_listen: ":443"
  tls:
    mode: manual
    cert_file: /nope/cert.pem
    key_file: /nope/key.pem
routes:
  - host: app.example.com
    path_prefix: /
    upstreams:
      - url: http://127.0.0.1:3000
`
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	err := validateManualTLSOnReload(cfgPath)
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "load manual cert/key") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidateManualTLSOnReload_DisabledModeSkips(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "waf.yaml")
	cfg := `
server:
  http_listen: ":80"
  tls:
    mode: disabled
routes:
  - host: app.example.com
    path_prefix: /
    upstreams:
      - url: http://127.0.0.1:3000
`
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := validateManualTLSOnReload(cfgPath); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestSIGHUPSequence_ReopenFailureDoesNotDropRuntime(t *testing.T) {
	// Simulates the SIGHUP handler sequence: reopen log (may fail) + reload.
	// Neither failure may drop the active runtime or break serving.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "waf.yaml")
	cfg := `
server:
  http_listen: ":8080"
routes:
  - host: app.example.com
    path_prefix: /
    upstreams:
      - url: ` + upstream.URL + `
`
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	logPath := filepath.Join(dir, "waf.log")
	lg, _, err := logger.NewWithFile(logPath)
	if err != nil {
		t.Fatalf("NewWithFile: %v", err)
	}

	mgr, err := proxy.NewManager(cfgPath, lg)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	h := proxy.NewHandler(mgr)
	ts := httptest.NewServer(h)
	defer ts.Close()

	doReq := func() int {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/ok", nil)
		req.Host = "app.example.com"
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	if code := doReq(); code != 200 {
		t.Fatalf("pre-sighup status=%d", code)
	}

	// Force reopen failure by replacing the log path with a directory (OpenFile fails).
	// This simulates a logrotate/path error without touching logger internals.
	if err := lg.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if err := os.Remove(logPath); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if err := os.Mkdir(logPath, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	if err := lg.Reopen(); err == nil {
		t.Fatal("expected reopen error")
	}
	// Runtime must still be active and serving after reopen failure.
	if mgr.Active() == nil {
		t.Fatal("runtime dropped after reopen failure")
	}
	if code := doReq(); code != 200 {
		t.Fatalf("post-reopen-failure status=%d", code)
	}

	// Reload failure must also keep runtime active.
	if err := os.WriteFile(cfgPath, []byte("server:\n  http_listen: \"bad\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Reload(); err == nil {
		t.Fatal("expected reload error")
	}
	if mgr.Active() == nil {
		t.Fatal("runtime dropped after reload failure")
	}
	if code := doReq(); code != 200 {
		t.Fatalf("post-reload-failure status=%d", code)
	}
}

func writeSelfSigned(t *testing.T, dir string) (certPath, keyPath string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("cert: %v", err)
	}
	certOut := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyOut := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	certPath = filepath.Join(dir, "cert.pem")
	keyPath = filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, certOut, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyOut, 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}
