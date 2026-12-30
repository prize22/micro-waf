package logger

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// Event is one structured log record.
type Event struct {
	Time           string   `json:"time"`
	RequestID      string   `json:"request_id,omitempty"`
	RouteID        string   `json:"route_id,omitempty"`
	Method         string   `json:"method,omitempty"`
	Host           string   `json:"host,omitempty"`
	Path           string   `json:"path,omitempty"`
	ClientIP       string   `json:"client_ip,omitempty"`
	Action         string   `json:"action"`
	Mode           string   `json:"mode,omitempty"`
	StatusCode     int      `json:"status_code"`
	LatencyMS      int64    `json:"latency_ms,omitempty"`
	MatchedRuleID  string   `json:"matched_rule_id,omitempty"`
	MatchedPolicy  string   `json:"matched_policy,omitempty"`
	Severity       string   `json:"severity,omitempty"`
	NormalizedPath string   `json:"normalized_path,omitempty"`
	Flags          []string `json:"normalized_flags,omitempty"`
	Upstream       string   `json:"upstream,omitempty"`
	Error          string   `json:"error,omitempty"`
	// Headers are included only when explicitly provided; values are redacted.
	Headers map[string]string `json:"headers,omitempty"`
}

// Logger writes JSON lines.
type Logger struct {
	mu       sync.Mutex
	out      io.Writer
	file     *os.File
	filePath string
}

// New creates a logger writing to stdout.
func New() *Logger {
	return &Logger{out: os.Stdout}
}

// NewWithWriter creates a logger with a custom writer (tests).
func NewWithWriter(w io.Writer) *Logger {
	return &Logger{out: w}
}

// NewWithFile creates a logger that writes to stdout and an optional file.
// The caller is responsible for closing the file if needed.
func NewWithFile(path string) (*Logger, *os.File, error) {
	if path == "" {
		return New(), nil, nil
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, nil, err
	}
	return &Logger{out: io.MultiWriter(os.Stdout, f), file: f, filePath: path}, f, nil
}

// Reopen reopens the log file (for logrotate/SIGHUP). It is safe if no file is configured.
func (l *Logger) Reopen() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.filePath == "" {
		return nil
	}
	f, err := os.OpenFile(l.filePath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	old := l.file
	l.file = f
	l.out = io.MultiWriter(os.Stdout, f)
	if old != nil {
		_ = old.Close()
	}
	return nil
}

// Close closes the underlying file if any.
func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return nil
	}
	err := l.file.Close()
	l.file = nil
	l.out = os.Stdout
	return err
}

// Log writes an event as a JSON line.
func (l *Logger) Log(e Event) {
	if e.Time == "" {
		e.Time = time.Now().UTC().Format(time.RFC3339Nano)
	}
	b, err := json.Marshal(e)
	if err != nil {
		b = []byte(`{"time":"` + e.Time + `","error":"log_marshal_failed"}`)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	_, _ = l.out.Write(append(b, '\n'))
}

var sensitiveHeaderNames = map[string]bool{
	"authorization":       true,
	"proxy-authorization": true,
	"cookie":              true,
	"set-cookie":          true,
	"x-api-key":           true,
	"x-auth-token":        true,
	"x-csrf-token":        true,
	"x-session-token":     true,
}

// RedactHeaders returns a copy of headers with sensitive values redacted.
func RedactHeaders(h http.Header) map[string]string {
	if len(h) == 0 {
		return nil
	}
	out := make(map[string]string, len(h))
	for k, vals := range h {
		lk := strings.ToLower(k)
		if sensitiveHeaderNames[lk] || strings.Contains(lk, "apikey") || strings.Contains(lk, "api-key") || strings.Contains(lk, "token") || strings.Contains(lk, "secret") {
			out[k] = "[REDACTED]"
			continue
		}
		v := strings.Join(vals, ",")
		if len(v) > 512 {
			v = v[:512] + "…"
		}
		out[k] = v
	}
	return out
}
