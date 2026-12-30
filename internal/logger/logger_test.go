package logger

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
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

func TestReopen_NoFileConfigured(t *testing.T) {
	l := New()
	if err := l.Reopen(); err != nil {
		t.Fatalf("reopen no-file logger: %v", err)
	}
	// should still be loggable
	l.Log(Event{Action: "ok"})
}

func TestReopen_RotatesToNewFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "waf.log")
	l, f, err := NewWithFile(path)
	if err != nil {
		t.Fatalf("NewWithFile: %v", err)
	}
	_ = f
	l.Log(Event{Action: "before_rotate", RequestID: "r1"})

	// Simulate logrotate: move current file away.
	rotated := path + ".1"
	if err := os.Rename(path, rotated); err != nil {
		t.Fatalf("rename: %v", err)
	}

	if err := l.Reopen(); err != nil {
		t.Fatalf("Reopen: %v", err)
	}
	l.Log(Event{Action: "after_rotate", RequestID: "r2"})
	_ = l.Close()

	rotatedData, err := os.ReadFile(rotated)
	if err != nil {
		t.Fatalf("read rotated: %v", err)
	}
	newData, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read new: %v", err)
	}
	if !strings.Contains(string(rotatedData), "before_rotate") {
		t.Fatalf("rotated file missing pre-rotate entry: %s", string(rotatedData))
	}
	if strings.Contains(string(rotatedData), "after_rotate") {
		t.Fatalf("rotated file should not contain post-rotate entry: %s", string(rotatedData))
	}
	if !strings.Contains(string(newData), "after_rotate") {
		t.Fatalf("new file missing post-rotate entry: %s", string(newData))
	}
}

func TestReopen_MissingPathFallsBackSafely(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "waf.log")
	l, _, err := NewWithFile(path)
	if err != nil {
		t.Fatalf("NewWithFile: %v", err)
	}
	l.Log(Event{Action: "before"})

	// Make reopen fail by pointing filePath to a missing directory.
	l.mu.Lock()
	l.filePath = filepath.Join(dir, "missing", "waf.log")
	l.mu.Unlock()

	err = l.Reopen()
	if err == nil {
		t.Fatal("expected reopen error for missing directory")
	}

	// Logger must remain usable and keep writing to the previous file.
	l.Log(Event{Action: "after_failure"})
	_ = l.Close()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	s := string(data)
	if !strings.Contains(s, "before") || !strings.Contains(s, "after_failure") {
		t.Fatalf("expected logger to keep writing old file, got: %s", s)
	}
}

func TestReopen_PermissionDeniedFallsBackSafely(t *testing.T) {
	// Skip when running as root (permission checks won't fail).
	if os.Geteuid() == 0 {
		t.Skip("running as root")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "waf.log")
	l, _, err := NewWithFile(path)
	if err != nil {
		t.Fatalf("NewWithFile: %v", err)
	}
	l.Log(Event{Action: "before"})

	blockedDir := filepath.Join(dir, "blocked")
	if err := os.Mkdir(blockedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(blockedDir, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(blockedDir, 0o755) })

	l.mu.Lock()
	l.filePath = filepath.Join(blockedDir, "waf.log")
	l.mu.Unlock()

	err = l.Reopen()
	if err == nil {
		// Some environments may still allow; don't make this flaky.
		t.Skip("permission denial not enforced in this environment")
	}

	l.Log(Event{Action: "after_failure"})
	_ = l.Close()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !strings.Contains(string(data), "after_failure") {
		t.Fatalf("expected logger to keep writing old file, got: %s", string(data))
	}
}
