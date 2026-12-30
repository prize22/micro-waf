package proxy

import (
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prize22/micro-waf/internal/config"
	"github.com/prize22/micro-waf/internal/logger"
	"github.com/prize22/micro-waf/internal/metrics"
	"github.com/prize22/micro-waf/internal/normalize"
	"github.com/prize22/micro-waf/internal/ratelimit"
	"github.com/prize22/micro-waf/internal/router"
	"github.com/prize22/micro-waf/internal/rules"
)

type bodyBudget struct {
	mu   sync.Mutex
	used int64
	max  int64
}

func (b *bodyBudget) tryAcquire(n int64) bool {
	if b == nil || b.max <= 0 {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.used+n > b.max {
		return false
	}
	b.used += n
	return true
}
func (b *bodyBudget) release(n int64) {
	if b == nil || b.max <= 0 || n <= 0 {
		return
	}
	b.mu.Lock()
	b.used -= n
	if b.used < 0 {
		b.used = 0
	}
	b.mu.Unlock()
}

// Runtime is the hot-swappable serving state.
type Runtime struct {
	cfg        *config.Config
	router     *router.Router
	engine     *rules.Engine
	trusted    *TrustedProxies
	log        *logger.Logger
	routes     []*routeRuntime
	byKey      map[string]*routeRuntime
	metrics    *metrics.Metrics
	failOpen   bool
	inflight   chan struct{}
	bodyBudget *bodyBudget
}

type routeRuntime struct {
	id        string
	route     config.Route
	mode      string
	policies  []rules.Policy
	limiter   *ratelimit.RouteLimiter
	upstreams []*upstreamRuntime
	totalW    int
	mu        sync.Mutex
	cursor    int
}

type upstreamRuntime struct {
	target *url.URL
	weight int
	proxy  *httputil.ReverseProxy
}

// Manager holds the active runtime and supports atomic hot reload.
type Manager struct {
	active     atomic.Pointer[Runtime]
	configPath string
	log        *logger.Logger
	metrics    *metrics.Metrics
}

// NewManager builds the initial runtime from configPath.
func NewManager(configPath string, lg *logger.Logger) (*Manager, error) {
	if lg == nil {
		lg = logger.New()
	}
	m := &Manager{configPath: configPath, log: lg, metrics: metrics.New()}
	rt, err := m.build()
	if err != nil {
		return nil, err
	}
	m.active.Store(rt)
	return m, nil
}

func (m *Manager) build() (*Runtime, error) {
	rt, err := BuildRuntime(m.configPath, m.log)
	if err != nil {
		return nil, err
	}
	rt.metrics = m.metrics
	return rt, nil
}

// Active returns the current runtime.
func (m *Manager) Active() *Runtime { return m.active.Load() }

// Metrics returns the manager metrics.
func (m *Manager) Metrics() *metrics.Metrics { return m.metrics }

// Reload validates and swaps config atomically. On failure the old runtime stays active.
func (m *Manager) Reload() error {
	rt, err := m.build()
	if err != nil {
		if m.metrics != nil {
			m.metrics.IncReloadFailure()
		}
		return err
	}
	m.active.Store(rt)
	if m.metrics != nil {
		m.metrics.IncReloadSuccess()
	}
	return nil
}

// BuildRuntime loads, validates, and compiles a serving runtime.
func BuildRuntime(configPath string, lg *logger.Logger) (*Runtime, error) {
	cfg, err := config.Load(configPath)
	if err != nil {
		return nil, err
	}
	return BuildRuntimeFromConfig(cfg, lg)
}

// BuildRuntimeFromConfig compiles an already-validated config.
func BuildRuntimeFromConfig(cfg *config.Config, lg *logger.Logger) (*Runtime, error) {
	if lg == nil {
		lg = logger.New()
	}
	rtr, err := router.New(cfg.Routes)
	if err != nil {
		return nil, fmt.Errorf("router: %w", err)
	}
	trusted, err := ParseTrustedProxies(cfg.TrustedProxies)
	if err != nil {
		return nil, fmt.Errorf("trusted_proxies: %w", err)
	}

	limits := normalize.DefaultLimits()
	if cfg.Normalizer.MaxDecodeRounds > 0 {
		limits.MaxDecodeRounds = cfg.Normalizer.MaxDecodeRounds
	}
	if cfg.Normalizer.MaxJSONDepth > 0 {
		limits.MaxJSONDepth = cfg.Normalizer.MaxJSONDepth
	}
	if cfg.Normalizer.MaxJSONValues > 0 {
		limits.MaxJSONValues = cfg.Normalizer.MaxJSONValues
	}
	if cfg.Normalizer.MaxJSONBytes > 0 {
		limits.MaxJSONBytes = cfg.Normalizer.MaxJSONBytes
	}
	eng := rules.NewEngine(limits)
	eng.SetDisabledRuleIDs(cfg.DisabledRuleIDs)

	policyByName := map[string]rules.Policy{}
	for i := range cfg.Policies {
		policyByName[cfg.Policies[i].Name] = cfg.Policies[i]
	}

	rt := &Runtime{cfg: cfg, router: rtr, engine: eng, trusted: trusted, log: lg, byKey: map[string]*routeRuntime{}}
	rt.failOpen = cfg.FailMode == config.FailOpen
	if cfg.MaxInflight > 0 {
		rt.inflight = make(chan struct{}, cfg.MaxInflight)
	}
	if cfg.MaxBodyBytesGlobal > 0 {
		rt.bodyBudget = &bodyBudget{max: cfg.MaxBodyBytesGlobal}
	}

	for i := range cfg.Routes {
		cr := cfg.Routes[i]
		rr := routeRuntime{
			id:    RouteID(&cr),
			route: cr,
			mode:  cfg.EffectiveMode(&cr),
		}
		for _, name := range cr.Policies {
			if p, ok := policyByName[name]; ok {
				rr.policies = append(rr.policies, p)
			}
		}
		if cr.RateLimit != nil {
			rr.limiter = ratelimit.NewRouteLimiter(cr.RateLimit.RequestsPerSecond, cr.RateLimit.Burst, cr.RateLimit.Key)
		}
		for j := range cr.Upstreams {
			u := cr.Upstreams[j]
			w := u.ResolvedWeight()
			if w <= 0 {
				continue // drained
			}
			parsed, err := url.Parse(u.URL)
			if err != nil {
				return nil, fmt.Errorf("route %s upstream %q: %w", rr.id, u.URL, err)
			}
			rp := newSingleHostProxy(parsed, cfg.UpstreamTLS, u, lg)
			rr.upstreams = append(rr.upstreams, &upstreamRuntime{target: parsed, weight: w, proxy: rp})
			rr.totalW += w
		}
		if rr.totalW <= 0 {
			return nil, fmt.Errorf("route %s: no selectable upstreams (all drained?)", rr.id)
		}
		rt.routes = append(rt.routes, &rr)
	}
	for _, rr := range rt.routes {
		rt.byKey[rr.id] = rr
	}
	return rt, nil
}

func newSingleHostProxy(target *url.URL, ut config.UpstreamTLS, u config.Upstream, lg *logger.Logger) *httputil.ReverseProxy {
	tlsServerName := strings.TrimSpace(u.TLSServerName)
	targetQuery := target.RawQuery
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			// Capture normalized forwarding headers set by the WAF handler.
			xff := pr.In.Header.Get("X-Forwarded-For")
			xfh := pr.In.Header.Get("X-Forwarded-Host")
			xfp := pr.In.Header.Get("X-Forwarded-Proto")
			xrid := pr.In.Header.Get("X-Request-ID")
			pr.SetURL(target)
			// Preserve target query semantics like NewSingleHostReverseProxy.
			if targetQuery == "" || pr.In.URL.RawQuery == "" {
				pr.Out.URL.RawQuery = targetQuery + pr.In.URL.RawQuery
			} else {
				pr.Out.URL.RawQuery = targetQuery + "&" + pr.In.URL.RawQuery
			}
			// Restore normalized forwarding headers (SetURL may set X-Forwarded-Host).
			if xff != "" {
				pr.Out.Header.Set("X-Forwarded-For", xff)
			} else {
				pr.Out.Header.Del("X-Forwarded-For")
			}
			if xfh != "" {
				pr.Out.Header.Set("X-Forwarded-Host", xfh)
			}
			if xfp != "" {
				pr.Out.Header.Set("X-Forwarded-Proto", xfp)
			}
			if xrid != "" {
				pr.Out.Header.Set("X-Request-ID", xrid)
			}
			// SNI/upstream Host override when configured.
			if tlsServerName != "" {
				pr.Out.Host = tlsServerName
			}
			// Clean hop-by-hop headers on the proxied request.
			cleanHopByHop(pr.Out.Header)
		},
	}

	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.ResponseHeaderTimeout = ut.TimeoutSecondsOrDefault()
	tr.TLSHandshakeTimeout = ut.HandshakeTimeoutSecondsOrDefault()
	if target.Scheme == "https" && (tlsServerName != "" || u.TLSInsecureSkipVerify) {
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		if tlsServerName != "" {
			tr.TLSClientConfig.ServerName = tlsServerName
		}
		if u.TLSInsecureSkipVerify {
			tr.TLSClientConfig.InsecureSkipVerify = true // #nosec G402 - explicit per-upstream opt-in, default false
		}
	}
	rp.Transport = tr
	rp.FlushInterval = 100 * time.Millisecond
	rp.ErrorHandler = func(w http.ResponseWriter, r *http.Request, e error) {
		reqID := RequestIDFromContext(r.Context())
		lg.Log(logger.Event{
			Time:       time.Now().UTC().Format(time.RFC3339Nano),
			RequestID:  reqID,
			Method:     r.Method,
			Host:       r.Host,
			Path:       r.URL.Path,
			Action:     "proxy_error",
			StatusCode: http.StatusBadGateway,
			Error:      e.Error(),
		})
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Request-ID", reqID)
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`{"error":"bad_gateway"}`))
	}
	rp.ModifyResponse = func(resp *http.Response) error {
		cleanHopByHop(resp.Header)
		// Do not leak upstream server identity by default.
		resp.Header.Del("Server")
		return nil
	}
	return rp
}

// RouteID returns a stable route identifier.
func RouteID(r *config.Route) string {
	host := strings.ToLower(strings.TrimSpace(r.Host))
	prefix := r.PathPrefix
	if prefix == "" {
		prefix = "/"
	}
	return host + prefix
}

// pickUpstream selects an upstream by weighted round robin.
func (rr *routeRuntime) pickUpstream() *upstreamRuntime {
	rr.mu.Lock()
	defer rr.mu.Unlock()
	if len(rr.upstreams) == 1 {
		return rr.upstreams[0]
	}
	// simple weighted RR over an expanded cursor
	total := rr.totalW
	if total <= 0 {
		return rr.upstreams[0]
	}
	start := rr.cursor % total
	rr.cursor = (rr.cursor + 1) % total
	seen := 0
	for _, u := range rr.upstreams {
		seen += u.weight
		if start < seen {
			return u
		}
	}
	return rr.upstreams[len(rr.upstreams)-1]
}

var hopByHop = map[string]bool{
	"connection":          true,
	"keep-alive":          true,
	"proxy-authenticate":  true,
	"proxy-authorization": true,
	"te":                  true,
	"trailer":             true,
	"transfer-encoding":   true,
	"upgrade":             true,
	"proxy-connection":    true,
}

func cleanHopByHop(h http.Header) {
	// Honor Connection header nominations.
	for _, c := range h.Values("Connection") {
		for _, f := range strings.Split(c, ",") {
			f = strings.TrimSpace(f)
			if f != "" {
				h.Del(f)
			}
		}
	}
	for k := range hopByHop {
		h.Del(k)
	}
}

// NewRequestID generates a random request ID.
func NewRequestID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%d", time.Now().UTC().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

// isSafeRequestID bounds incoming request IDs.
func isSafeRequestID(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for _, c := range s {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}
