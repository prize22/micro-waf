package logger

import (
	"net/http"
	"testing"
)

func TestRedactHeaders(t *testing.T) {
	h := http.Header{}
	h.Set("Authorization", "Bearer secret")
	h.Set("Cookie", "session=abc")
	h.Set("X-Api-Key", "key123")
	h.Set("X-Custom-Token", "tok")
	h.Set("User-Agent", "curl/8.0")
	got := RedactHeaders(h)
	if got["Authorization"] != "[REDACTED]" {
		t.Fatalf("authorization not redacted: %v", got["Authorization"])
	}
	if got["Cookie"] != "[REDACTED]" {
		t.Fatalf("cookie not redacted")
	}
	if got["X-Api-Key"] != "[REDACTED]" {
		t.Fatalf("x-api-key not redacted")
	}
	if got["X-Custom-Token"] != "[REDACTED]" {
		t.Fatalf("token header not redacted")
	}
	if got["User-Agent"] != "curl/8.0" {
		t.Fatalf("user-agent should pass: %v", got["User-Agent"])
	}
}
