package test

import (
	"bytes"
	"compress/gzip"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prize22/micro-waf/internal/logger"
	"github.com/prize22/micro-waf/internal/proxy"
)

func writeTempConfig(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func newTestManager(t *testing.T, cfg string) *proxy.Manager {
	t.Helper()
	p := writeTempConfig(t, cfg)
	mgr, err := proxy.NewManager(p, logger.New())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	return mgr
}

func doReq(t *testing.T, h http.Handler, method, target, body string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var r *http.Request
	if body == "" {
		r = httptest.NewRequest(method, target, nil)
	} else {
		r = httptest.NewRequest(method, target, strings.NewReader(body))
	}
	r.Host = "app.example.com"
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func gzipBytes(t *testing.T, s string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestGzipInspection_BlockedAndBenign(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer backend.Close()

	cfg := `
default_mode: enforce
server:
  http_listen: ":8080"
policies:
  - name: p
    rules:
      - id: sqli
        action: block
        severity: high
        any_of:
          - target: body_text
            regex: "(?i)union\\s+select"
routes:
  - host: "app.example.com"
    path_prefix: "/"
    policies: [p]
    upstreams:
      - url: ` + backend.URL + `
`
	mgr := newTestManager(t, cfg)
	h := proxy.NewHandler(mgr)

	// malicious gzipped body should be blocked
	mal := gzipBytes(t, "q=1+UNION+SELECT+password+FROM+users")
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "http://app.example.com/api", bytes.NewReader(mal))
	r.Host = "app.example.com"
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Content-Encoding", "gzip")
	h.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatalf("expected 403 for gzipped sqli, got %d body=%s", w.Code, w.Body.String())
	}

	// benign gzipped body should pass
	ok := gzipBytes(t, "q=hello+world")
	w2 := httptest.NewRecorder()
	r2 := httptest.NewRequest(http.MethodPost, "http://app.example.com/api", bytes.NewReader(ok))
	r2.Host = "app.example.com"
	r2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r2.Header.Set("Content-Encoding", "gzip")
	h.ServeHTTP(w2, r2)
	if w2.Code != 200 {
		t.Fatalf("expected 200 for benign gzipped, got %d body=%s", w2.Code, w2.Body.String())
	}
}

func TestMultipartInspection_BlockedAndBenign(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer backend.Close()

	cfg := `
default_mode: enforce
server:
  http_listen: ":8080"
policies:
  - name: p
    rules:
      - id: sqli
        action: block
        severity: high
        any_of:
          - target: body_text
            regex: "(?i)union\\s+select"
routes:
  - host: "app.example.com"
    path_prefix: "/"
    policies: [p]
    upstreams:
      - url: ` + backend.URL + `
`
	mgr := newTestManager(t, cfg)
	h := proxy.NewHandler(mgr)

	// malicious multipart
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("q", "1 UNION SELECT password FROM users")
	_ = mw.Close()
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "http://app.example.com/api", bytes.NewReader(buf.Bytes()))
	r.Host = "app.example.com"
	r.Header.Set("Content-Type", mw.FormDataContentType())
	h.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatalf("expected 403 for multipart sqli, got %d body=%s", w.Code, w.Body.String())
	}

	// benign multipart
	var buf2 bytes.Buffer
	mw2 := multipart.NewWriter(&buf2)
	_ = mw2.WriteField("q", "hello world")
	_ = mw2.Close()
	w2 := httptest.NewRecorder()
	r2 := httptest.NewRequest(http.MethodPost, "http://app.example.com/api", bytes.NewReader(buf2.Bytes()))
	r2.Host = "app.example.com"
	r2.Header.Set("Content-Type", mw2.FormDataContentType())
	h.ServeHTTP(w2, r2)
	if w2.Code != 200 {
		t.Fatalf("expected 200 for benign multipart, got %d body=%s", w2.Code, w2.Body.String())
	}
}

func TestFailMode_OpenVsClosed_OnDecodeError(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`ok`))
	}))
	defer backend.Close()

	base := func(failMode string) string {
		return `
default_mode: enforce
fail_mode: ` + failMode + `
server:
  http_listen: ":8080"
policies:
  - name: p
    rules:
      - id: sqli
        action: block
        severity: high
        any_of:
          - target: body_text
            regex: "(?i)union\\s+select"
routes:
  - host: "app.example.com"
    path_prefix: "/"
    policies: [p]
    upstreams:
      - url: ` + backend.URL + `
`
	}

	// closed: invalid gzip -> 400
	mgrClosed := newTestManager(t, base("closed"))
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "http://app.example.com/api", strings.NewReader("not-gzip"))
	r.Host = "app.example.com"
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Content-Encoding", "gzip")
	proxy.NewHandler(mgrClosed).ServeHTTP(w, r)
	if w.Code != 400 {
		t.Fatalf("closed mode expected 400 on invalid gzip, got %d body=%s", w.Code, w.Body.String())
	}

	// open: invalid gzip -> forwards to backend (200)
	mgrOpen := newTestManager(t, base("open"))
	w2 := httptest.NewRecorder()
	r2 := httptest.NewRequest(http.MethodPost, "http://app.example.com/api", strings.NewReader("not-gzip"))
	r2.Host = "app.example.com"
	r2.Header.Set("Content-Type", "application/json")
	r2.Header.Set("Content-Encoding", "gzip")
	proxy.NewHandler(mgrOpen).ServeHTTP(w2, r2)
	if w2.Code != 200 {
		t.Fatalf("open mode expected 200 on invalid gzip, got %d body=%s", w2.Code, w2.Body.String())
	}
}

func TestWebSocketUpgrade_PassesThrough(t *testing.T) {
	// backend that returns 101-like response
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.ToLower(r.Header.Get("Upgrade")) == "websocket" {
			w.Header().Set("Connection", "Upgrade")
			w.Header().Set("Upgrade", "websocket")
			w.WriteHeader(101)
			return
		}
		w.WriteHeader(200)
	}))
	defer backend.Close()

	cfg := `
default_mode: enforce
server:
  http_listen: ":8080"
policies: []
routes:
  - host: "app.example.com"
    path_prefix: "/"
    upstreams:
      - url: ` + backend.URL + `
`
	mgr := newTestManager(t, cfg)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "http://app.example.com/ws", nil)
	r.Host = "app.example.com"
	r.Header.Set("Connection", "Upgrade")
	r.Header.Set("Upgrade", "websocket")
	r.Header.Set("X-Forwarded-For", "203.0.113.9") // spoofed, untrusted
	proxy.NewHandler(mgr).ServeHTTP(w, r)
	if w.Code != 101 && w.Code != 200 {
		t.Fatalf("expected websocket pass-through (101/200), got %d", w.Code)
	}
	// Pass-through path taken (no body buffering/blocking). Spoofed XFF is stripped by handler.
}
