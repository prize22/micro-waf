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
	RequestID      string   `json:"request_id"`
	RouteID        string   `json:"route_id,omitempty"`
	Method         string   `json:"method"`
	Host           string   `json:"host"`
	Path           string   `json:"path"`
	ClientIP       string   `json:"client_ip,omitempty"`
	Action         string   `json:"action"`
	Mode           string   `json:"mode,omitempty"`
	StatusCode     int      `json:"status_code"`
	LatencyMS      int64    `json:"latency_ms"`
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
	mu  sync.Mutex
	out io.Writer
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
// The caller is responsible for closing the file if needed; for Stage 3 we
// keep it simple and return the logger.
func NewWithFile(path string) (*Logger, *os.File, error) {
	if path == "" {
		return New(), nil, nil
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, nil, err
	}
	return &Logger{out: io.MultiWriter(os.Stdout, f)}, f, nil
}

// Log writes an event as a JSON line.
func (l *Logger) Log(e Event) {
	if e.Time == "" {
		e.Time = time.Now().UTC().Format(time.RFC3339Nano)
	}
	b, err := json.Marshal(e)
	if err != nil {
		// fallback: minimal line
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
		// do not log cookie-like huge values; join small values
		v := strings.Join(vals, ",")
		if len(v) > 512 {
			v = v[:512] + "…"
		}
		out[k] = v
	}
	return out
}
