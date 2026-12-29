package proxy

import (
	"net/http"
	"testing"
)

func mustTrusted(t *testing.T, cidrs ...string) *TrustedProxies {
	t.Helper()
	tp, err := ParseTrustedProxies(cidrs)
	if err != nil {
		t.Fatalf("parse trusted: %v", err)
	}
	return tp
}

func TestExtractClientIP_UntrustedPeerIgnoresXFF(t *testing.T) {
	tp := mustTrusted(t, "10.0.0.0/8")
	h := http.Header{}
	h.Set("X-Forwarded-For", "203.0.113.9")
	h.Set("CF-Connecting-IP", "203.0.113.10")
	got := ExtractClientIP("198.51.100.20:12345", h, tp)
	if got != "198.51.100.20" {
		t.Fatalf("got %q", got)
	}
}

func TestExtractClientIP_TrustedPeerUsesCFConnectingIP(t *testing.T) {
	tp := mustTrusted(t, "10.0.0.0/8")
	h := http.Header{}
	h.Set("CF-Connecting-IP", "203.0.113.9")
	h.Set("X-Forwarded-For", "198.51.100.1, 10.0.0.5")
	got := ExtractClientIP("10.0.0.5:1234", h, tp)
	if got != "203.0.113.9" {
		t.Fatalf("got %q", got)
	}
}

func TestExtractClientIP_XFFRightToLeftStripsTrusted(t *testing.T) {
	tp := mustTrusted(t, "10.0.0.0/8", "127.0.0.1/32")
	h := http.Header{}
	h.Add("X-Forwarded-For", "203.0.113.9, 10.0.0.1, 10.0.0.2")
	got := ExtractClientIP("10.0.0.2:5555", h, tp)
	if got != "203.0.113.9" {
		t.Fatalf("got %q", got)
	}
}

func TestExtractClientIP_AllTrustedReturnsLeftmost(t *testing.T) {
	tp := mustTrusted(t, "10.0.0.0/8")
	h := http.Header{}
	h.Set("X-Forwarded-For", "10.0.0.1, 10.0.0.2")
	got := ExtractClientIP("10.0.0.9:1234", h, tp)
	if got != "10.0.0.1" {
		t.Fatalf("got %q", got)
	}
}

func TestExtractClientIP_NoTrustedProxies(t *testing.T) {
	h := http.Header{}
	h.Set("X-Forwarded-For", "203.0.113.9")
	got := ExtractClientIP("198.51.100.20:12345", h, nil)
	if got != "198.51.100.20" {
		t.Fatalf("got %q", got)
	}
}

func TestParseIP_IPv4Mapped(t *testing.T) {
	ip := ParseIP("::ffff:127.0.0.1")
	if ip == nil || ip.String() != "127.0.0.1" {
		t.Fatalf("got %v", ip)
	}
}
