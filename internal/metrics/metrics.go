package metrics

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync/atomic"
)

// Metrics holds lightweight Prometheus-style counters.
type Metrics struct {
	RequestsTotal    atomic.Int64
	BlockedTotal     atomic.Int64
	MonitorTotal     atomic.Int64
	RateLimitedTotal atomic.Int64
	UpstreamErrors   atomic.Int64
	ReloadFailures   atomic.Int64
	ReloadSuccesses  atomic.Int64
}

// New returns a zeroed Metrics.
func New() *Metrics { return &Metrics{} }

func (m *Metrics) IncRequests()      { m.RequestsTotal.Add(1) }
func (m *Metrics) IncBlocked()       { m.BlockedTotal.Add(1) }
func (m *Metrics) IncMonitor()       { m.MonitorTotal.Add(1) }
func (m *Metrics) IncRateLimited()   { m.RateLimitedTotal.Add(1) }
func (m *Metrics) IncUpstreamError() { m.UpstreamErrors.Add(1) }
func (m *Metrics) IncReloadFailure() { m.ReloadFailures.Add(1) }
func (m *Metrics) IncReloadSuccess() { m.ReloadSuccesses.Add(1) }

// Handler serves Prometheus text exposition format.
func (m *Metrics) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		lines := []struct {
			name string
			help string
			val  int64
		}{
			{"micro_waf_requests_total", "Total requests handled by the WAF data plane.", m.RequestsTotal.Load()},
			{"micro_waf_blocked_total", "Total requests blocked (enforce).", m.BlockedTotal.Load()},
			{"micro_waf_monitor_total", "Total requests that would be blocked in monitor mode.", m.MonitorTotal.Load()},
			{"micro_waf_rate_limited_total", "Total requests rejected with 429.", m.RateLimitedTotal.Load()},
			{"micro_waf_upstream_errors_total", "Total upstream/proxy errors.", m.UpstreamErrors.Load()},
			{"micro_waf_reload_failures_total", "Total config reload failures (old runtime kept).", m.ReloadFailures.Load()},
			{"micro_waf_reload_success_total", "Total successful config reloads.", m.ReloadSuccesses.Load()},
		}
		// stable order already
		var b strings.Builder
		for _, l := range lines {
			fmt.Fprintf(&b, "# HELP %s %s\n", l.name, l.help)
			fmt.Fprintf(&b, "# TYPE %s counter\n", l.name)
			fmt.Fprintf(&b, "%s %d\n", l.name, l.val)
		}
		_ = sort.Slice
		_, _ = w.Write([]byte(b.String()))
	})
}
