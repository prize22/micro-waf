package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/prize22/micro-waf/internal/logger"
)

func writeTempConfig(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return p
}

func TestIntegration_EnforceMonitor_XFF_RateLimit_HotReloadRollback(t *testing.T) {
	// Upstream echo server
	var upstreamHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		w.Header().Set("X-Upstream", "ok")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	dir := t.TempDir()
	// Trusted proxies includes 127.0.0.1 so XFF is honored in the "trusted" scenario.
	cfgTrusted := `
default_mode: enforce
server:
  http_listen: ":8080"
trusted_proxies:
  - 127.0.0.1/32
policies:
  - name: block-bad
    rules:
      - id: block-bad-ip
        severity: high
        match:
          target: client_ip
          cidr: ["203.0.113.9/32"]
        action: block
        status_code: 403
  - name: sqli
    rules:
      - id: sqli-union
        target: query
        pattern: '(?i)union\s+select'
        action: block
        status_code: 403
routes:
  - host: app.test
    path_prefix: /
    mode: enforce
    policies: [block-bad, sqli]
    rate_limit:
      requests_per_second: 100
      burst: 100
      key: "client_ip"
    upstreams:
      - url: ` + upstream.URL + `
`
	cfgMonitor := `
default_mode: enforce
server:
  http_listen: ":8080"
trusted_proxies:
  - 127.0.0.1/32
policies:
  - name: sqli
    rules:
      - id: sqli-union
        target: query
        pattern: '(?i)union\s+select'
        action: block
        status_code: 403
routes:
  - host: app.test
    path_prefix: /
    mode: monitor
    policies: [sqli]
    upstreams:
      - url: ` + upstream.URL + `
`
	cfgNoTrust := `
default_mode: enforce
server:
  http_listen: ":8080"
policies:
  - name: block-bad
    rules:
      - id: block-bad-ip
        severity: high
        match:
          target: client_ip
          cidr: ["203.0.113.9/32"]
        action: block
        status_code: 403
routes:
  - host: app.test
    path_prefix: /
    mode: enforce
    policies: [block-bad]
    upstreams:
      - url: ` + upstream.URL + `
`
	cfgRate := `
default_mode: enforce
server:
  http_listen: ":8080"
routes:
  - host: app.test
    path_prefix: /
    mode: enforce
    rate_limit:
      requests_per_second: 1
      burst: 1
      key: "client_ip"
    upstreams:
      - url: ` + upstream.URL + `
`
	_ = cfgMonitor
	_ = cfgNoTrust
	_ = cfgRate

	path := writeTempConfig(t, dir, "config.yaml", cfgTrusted)
	lg := logger.NewWithWriter(io.Discard)
	mgr, err := NewManager(path, lg)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	h := NewHandler(mgr)
	ts := httptest.NewServer(h)
	defer ts.Close()

	do := func(method, url, xff string, headers map[string]string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(method, url, nil)
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		req.Host = "app.test"
		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatalf("do: %v", err)
		}
		return resp
	}

	// 1) Enforce: malicious query blocked.
	resp := do(http.MethodGet, ts.URL+"/api/items?id=1%20UNION%20SELECT%20password", "", nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("enforce block expected 403, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// 2) XFF spoofing protection: peer is 127.0.0.1 but config says trusted_proxies includes 127.0.0.1,
	// so XFF is honored. This means an attacker controlling XFF through a trusted proxy could spoof.
	// The SECURITY property is: untrusted peers cannot spoof. We test that below with cfgNoTrust.
	resp = do(http.MethodGet, ts.URL+"/ok", "203.0.113.9", nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("trusted-proxy XFF should be honored -> blocked by client_ip rule, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// 3) XFF spoofing ignored when peer not trusted.
	path2 := writeTempConfig(t, dir, "config_notrust.yaml", cfgNoTrust)
	mgr2, err := NewManager(path2, lg)
	if err != nil {
		t.Fatalf("NewManager notrust: %v", err)
	}
	ts2 := httptest.NewServer(NewHandler(mgr2))
	defer ts2.Close()
	req, _ := http.NewRequest(http.MethodGet, ts2.URL+"/ok", nil)
	req.Host = "app.test"
	req.Header.Set("X-Forwarded-For", "203.0.113.9") // spoof attempt
	req.Header.Set("CF-Connecting-IP", "203.0.113.9")
	resp, err = ts2.Client().Do(req)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("spoofed XFF should be ignored when peer not trusted, got %d body=%s", resp.StatusCode, string(b))
	}
	resp.Body.Close()

	// 4) Monitor mode: malicious request is logged but forwarded.
	pathMon := writeTempConfig(t, dir, "config_monitor.yaml", cfgMonitor)
	if err := os.WriteFile(path, []byte(cfgMonitor), 0o600); err != nil { // overwrite original for reload test later
		t.Fatalf("write: %v", err)
	}
	_ = pathMon
	mgrMon, err := NewManager(pathMon, lg)
	if err != nil {
		t.Fatalf("NewManager monitor: %v", err)
	}
	tsMon := httptest.NewServer(NewHandler(mgrMon))
	defer tsMon.Close()
	before := upstreamHits.Load()
	req, _ = http.NewRequest(http.MethodGet, tsMon.URL+"/api/items?id=1%20UNION%20SELECT%20password", nil)
	req.Host = "app.test"
	resp, err = tsMon.Client().Do(req)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("monitor mode should forward, got %d body=%s", resp.StatusCode, string(b))
	}
	resp.Body.Close()
	if upstreamHits.Load() <= before {
		t.Fatalf("monitor mode should have forwarded to upstream")
	}

	// 5) Rate limiting.
	pathRate := writeTempConfig(t, dir, "config_rate.yaml", cfgRate)
	mgrRate, err := NewManager(pathRate, lg)
	if err != nil {
		t.Fatalf("NewManager rate: %v", err)
	}
	tsRate := httptest.NewServer(NewHandler(mgrRate))
	defer tsRate.Close()
	req, _ = http.NewRequest(http.MethodGet, tsRate.URL+"/ok", nil)
	req.Host = "app.test"
	resp, err = tsRate.Client().Do(req)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first request should pass, got %d", resp.StatusCode)
	}
	resp.Body.Close()
	req, _ = http.NewRequest(http.MethodGet, tsRate.URL+"/ok", nil)
	req.Host = "app.test"
	resp, err = tsRate.Client().Do(req)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("second request should be rate limited, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// 6) Hot reload rollback: bad config fails, old runtime remains active.
	// mgr (trusted, enforce) is still serving on ts.
	// write invalid config to its path.
	bad := "server:\n  http_listen: \"not-an-addr\"\n"
	if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
		t.Fatalf("write bad: %v", err)
	}
	if err := mgr.Reload(); err == nil {
		t.Fatalf("reload should fail on invalid config")
	}
	// old runtime should still block the malicious request
	req, _ = http.NewRequest(http.MethodGet, ts.URL+"/api/items?id=1%20UNION%20SELECT%20password", nil)
	req.Host = "app.test"
	resp, err = ts.Client().Do(req)
	if err != nil {
		t.Fatalf("do after failed reload: %v", err)
	}
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("old runtime should remain active after failed reload, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// Also verify reload succeeds with a valid new config (monitor) and swaps behavior.
	if err := os.WriteFile(path, []byte(cfgMonitor), 0o600); err != nil {
		t.Fatalf("write monitor: %v", err)
	}
	if err := mgr.Reload(); err != nil {
		t.Fatalf("reload should succeed: %v", err)
	}
	before = upstreamHits.Load()
	req, _ = http.NewRequest(http.MethodGet, ts.URL+"/api/items?id=1%20UNION%20SELECT%20password", nil)
	req.Host = "app.test"
	resp, err = ts.Client().Do(req)
	if err != nil {
		t.Fatalf("do after reload: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("after reload to monitor, should forward; got %d body=%s", resp.StatusCode, string(b))
	}
	resp.Body.Close()
	if upstreamHits.Load() <= before {
		t.Fatalf("should have proxied after reload")
	}
	_ = strings.TrimSpace
}
