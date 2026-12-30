package proxy

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/prize22/micro-waf/internal/config"
	"github.com/prize22/micro-waf/internal/logger"
	"github.com/prize22/micro-waf/internal/rules"
)

type ctxKey string

const requestIDKey ctxKey = "request_id"

// RequestIDFromContext returns the request ID.
func RequestIDFromContext(ctx context.Context) string {
	v, _ := ctx.Value(requestIDKey).(string)
	return v
}

// Handler is the WAF reverse-proxy handler.
type Handler struct {
	manager *Manager
}

// NewHandler creates a handler around a manager.
func NewHandler(m *Manager) *Handler { return &Handler{manager: m} }

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rt := h.manager.Active()
	if rt == nil {
		http.Error(w, "service unavailable", http.StatusServiceUnavailable)
		return
	}
	if h.manager.metrics != nil {
		h.manager.metrics.IncRequests()
	}
	rt.serveHTTP(w, r, h.manager)
}

func (rt *Runtime) serveHTTP(w http.ResponseWriter, r *http.Request, mgr *Manager) {
	start := time.Now()
	reqID := strings.TrimSpace(r.Header.Get("X-Request-ID"))
	if !isSafeRequestID(reqID) {
		reqID = NewRequestID()
	}
	ctx := context.WithValue(r.Context(), requestIDKey, reqID)
	r = r.WithContext(ctx)

	if rt.inflight != nil {
		select {
		case rt.inflight <- struct{}{}:
			defer func() { <-rt.inflight }()
		default:
			writeJSON(w, http.StatusServiceUnavailable, `{"error":"too_many_requests_inflight"}`)
			return
		}
	}
	w.Header().Set("X-Request-ID", reqID)

	clientIP := ExtractClientIP(r.RemoteAddr, r.Header, rt.trusted)
	host := r.Host
	path := r.URL.Path
	if path == "" {
		path = "/"
	}

	route, ok := rt.router.Match(host, path)
	if !ok {
		rt.log.Log(logger.Event{
			Time: time.Now().UTC().Format(time.RFC3339Nano), RequestID: reqID,
			Method: r.Method, Host: host, Path: path, ClientIP: clientIP,
			Action: "route_not_found", StatusCode: http.StatusNotFound,
			LatencyMS: time.Since(start).Milliseconds(),
		})
		writeJSON(w, http.StatusNotFound, `{"error":"route_not_found"}`)
		return
	}
	rr := rt.byKey[RouteID(route)]
	if rr == nil {
		// should not happen; fallback to linear scan
		for _, cand := range rt.routes {
			if cand.id == RouteID(route) {
				rr = cand
				break
			}
		}
	}
	if rr == nil {
		writeJSON(w, http.StatusNotFound, `{"error":"route_not_found"}`)
		return
	}

	routeID := rr.id
	mode := rr.mode

	// Rate limiting (per route, before body reads / expensive inspection).
	if rr.limiter != nil {
		key := rr.limiter.Key(r.Header, clientIP)
		if !rr.limiter.Allow(key) {
			rt.log.Log(logger.Event{
				Time: time.Now().UTC().Format(time.RFC3339Nano), RequestID: reqID, RouteID: routeID,
				Method: r.Method, Host: host, Path: path, ClientIP: clientIP,
				Action: "rate_limited", Mode: mode, StatusCode: http.StatusTooManyRequests,
				LatencyMS: time.Since(start).Milliseconds(),
			})
			if mgr != nil && mgr.metrics != nil {
				mgr.metrics.IncRateLimited()
			}
			w.Header().Set("Retry-After", "1")
			writeJSON(w, http.StatusTooManyRequests, `{"error":"rate_limited"}`)
			return
		}
	}

	// WebSocket/upgrade pass-through: after route + trusted-proxy IP + rate-limit checks,
	// skip body buffering/inspection and proxy the upgrade.
	if isWebSocketUpgrade(r) {
		rt.proxyUpgrade(w, r, mgr, rr, routeID, host, clientIP, mode, start, reqID)
		return
	}

	// Read body with bound.
	maxBody := route.EffectiveMaxBodyBytes()
	if rt.bodyBudget != nil && !rt.bodyBudget.tryAcquire(maxBody) {
		writeJSON(w, http.StatusServiceUnavailable, `{"error":"body_budget_exceeded"}`)
		return
	}
	if rt.bodyBudget != nil {
		defer rt.bodyBudget.release(maxBody)
	}
	var bodyBytes []byte
	shouldReadBody := r.Body != nil && r.Method != http.MethodGet && r.Method != http.MethodHead
	if !shouldReadBody && r.Body != nil {
		// Bounded inspection for non-standard/GET bodies when present.
		if r.ContentLength > 0 || len(r.TransferEncoding) > 0 {
			shouldReadBody = true
		}
	}
	if shouldReadBody {
		limited := io.LimitReader(r.Body, maxBody+1)
		b, err := io.ReadAll(limited)
		_ = r.Body.Close()
		if err != nil {
			rt.log.Log(logger.Event{Time: time.Now().UTC().Format(time.RFC3339Nano), RequestID: reqID, RouteID: routeID, Method: r.Method, Host: host, Path: path, ClientIP: clientIP, Action: "body_read_error", StatusCode: http.StatusBadRequest, LatencyMS: time.Since(start).Milliseconds(), Error: err.Error()})
			if !rt.failOpen {
				writeJSON(w, http.StatusBadRequest, `{"error":"invalid_body"}`)
				return
			}
			bodyBytes = nil
		}
		if int64(len(b)) > maxBody {
			rt.log.Log(logger.Event{Time: time.Now().UTC().Format(time.RFC3339Nano), RequestID: reqID, RouteID: routeID, Method: r.Method, Host: host, Path: path, ClientIP: clientIP, Action: "body_too_large", StatusCode: http.StatusRequestEntityTooLarge, LatencyMS: time.Since(start).Milliseconds()})
			writeJSON(w, http.StatusRequestEntityTooLarge, `{"error":"request_body_too_large"}`)
			return
		}
		bodyBytes = b
		// restore body for upstream
		r.Body = io.NopCloser(bytes.NewReader(bodyBytes))
		r.ContentLength = int64(len(bodyBytes))
		r.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(bodyBytes)), nil }
	}

	// Bounded decompression for inspection (gzip/deflate). Unsupported encodings rejected.
	inspectBody := bodyBytes
	if ce := strings.TrimSpace(strings.ToLower(r.Header.Get("Content-Encoding"))); ce != "" && ce != "identity" {
		dec, decErr := decodeBodyForInspection(ce, bodyBytes, maxBody)
		if decErr != nil {
			status := http.StatusUnsupportedMediaType
			msg := `{"error":"unsupported_content_encoding"}`
			if strings.Contains(decErr.Error(), "too_large") {
				status = http.StatusRequestEntityTooLarge
				msg = `{"error":"request_body_too_large"}`
			}
			if strings.Contains(decErr.Error(), "invalid") {
				status = http.StatusBadRequest
				msg = `{"error":"invalid_body_encoding"}`
			}
			rt.log.Log(logger.Event{Time: time.Now().UTC().Format(time.RFC3339Nano), RequestID: reqID, RouteID: routeID, Method: r.Method, Host: host, Path: path, ClientIP: clientIP, Action: "body_decode_error", StatusCode: status, LatencyMS: time.Since(start).Milliseconds(), Error: decErr.Error()})
			if !rt.failOpen {
				writeJSON(w, status, msg)
				return
			}
			inspectBody = nil
		} else {
			inspectBody = dec
		}
	}
	// Bounded multipart extraction for inspection.
	if len(inspectBody) > 0 && strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "multipart/form-data") {
		text, mpErr := extractMultipartForInspection(r.Header.Get("Content-Type"), inspectBody, maxBody)
		if mpErr != nil {
			status := http.StatusBadRequest
			msg := `{"error":"invalid_multipart"}`
			if strings.Contains(mpErr.Error(), "too_large") {
				status = http.StatusRequestEntityTooLarge
				msg = `{"error":"request_body_too_large"}`
			}
			rt.log.Log(logger.Event{Time: time.Now().UTC().Format(time.RFC3339Nano), RequestID: reqID, RouteID: routeID, Method: r.Method, Host: host, Path: path, ClientIP: clientIP, Action: "multipart_error", StatusCode: status, LatencyMS: time.Since(start).Milliseconds(), Error: mpErr.Error()})
			if !rt.failOpen {
				writeJSON(w, status, msg)
				return
			}
			inspectBody = nil
		} else {
			inspectBody = []byte(text)
		}
	}

	// Evaluate WAF rules.
	action, matched, norm := rt.evaluate(routeID, rr, r, clientIP, inspectBody)

	// Handle WAF decision.
	switch action {
	case "block", "challenge":
		status := http.StatusForbidden
		if matched != nil && matched.StatusCode > 0 {
			status = matched.StatusCode
		}
		ev := logger.Event{
			Time: time.Now().UTC().Format(time.RFC3339Nano), RequestID: reqID, RouteID: routeID,
			Method: r.Method, Host: host, Path: path, ClientIP: clientIP,
			Mode: mode, StatusCode: status, LatencyMS: time.Since(start).Milliseconds(),
			NormalizedPath: norm.Path.Normalized, Flags: norm.Normalization,
		}
		if matched != nil {
			ev.MatchedRuleID = matched.RuleID
			ev.MatchedPolicy = matched.Policy
			ev.Severity = string(matched.Severity)
		}
		if mode == config.ModeMonitor {
			ev.Action = "monitor_" + action
			rt.log.Log(ev)
			if mgr != nil && mgr.metrics != nil {
				mgr.metrics.IncMonitor()
			}
			// fall through to proxy
		} else {
			ev.Action = action
			rt.log.Log(ev)
			if mgr != nil && mgr.metrics != nil {
				mgr.metrics.IncBlocked()
			}
			writeJSON(w, status, `{"error":"blocked","request_id":"`+reqID+`"}`)
			return
		}
	case "log":
		ev := logger.Event{
			Time: time.Now().UTC().Format(time.RFC3339Nano), RequestID: reqID, RouteID: routeID,
			Method: r.Method, Host: host, Path: path, ClientIP: clientIP,
			Action: "log", Mode: mode, StatusCode: 0, LatencyMS: time.Since(start).Milliseconds(),
			NormalizedPath: norm.Path.Normalized, Flags: norm.Normalization,
		}
		if matched != nil {
			ev.MatchedRuleID = matched.RuleID
			ev.MatchedPolicy = matched.Policy
			ev.Severity = string(matched.Severity)
		}
		rt.log.Log(ev)
		// continue to proxy
	default:
		// allow / no match - continue
	}

	// Proxy upstream.
	up := rr.pickUpstream()
	// Normalize forwarding headers: strip spoofed client-supplied values and
	// forward a canonical client IP. Do not append the WAF's own hop.
	remoteTrusted := rt.trusted != nil && rt.trusted.IsTrusted(ParseRemoteAddr(r.RemoteAddr))
	trustedProto := ""
	if remoteTrusted {
		switch strings.ToLower(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto"))) {
		case "https":
			trustedProto = "https"
		case "http":
			trustedProto = "http"
		}
	}
	r.Header.Del("CF-Connecting-IP")
	r.Header.Del("True-Client-IP")
	r.Header.Del("X-Real-IP")
	if clientIP != "" {
		r.Header.Set("X-Forwarded-For", clientIP)
	} else {
		r.Header.Del("X-Forwarded-For")
	}
	r.Header.Set("X-Forwarded-Host", host)
	if r.TLS != nil {
		r.Header.Set("X-Forwarded-Proto", "https")
	} else if trustedProto != "" {
		r.Header.Set("X-Forwarded-Proto", trustedProto)
	} else {
		r.Header.Set("X-Forwarded-Proto", "http")
	}
	r.Header.Set("X-Request-ID", reqID)

	// Capture status via wrapper.
	rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
	up.proxy.ServeHTTP(rec, r)
	if rec.status >= 502 && rec.status <= 504 {
		if mgr != nil && mgr.metrics != nil {
			mgr.metrics.IncUpstreamError()
		}
	}

	rt.log.Log(logger.Event{
		Time: time.Now().UTC().Format(time.RFC3339Nano), RequestID: reqID, RouteID: routeID,
		Method: r.Method, Host: host, Path: path, ClientIP: clientIP,
		Action: "proxied", Mode: mode, StatusCode: rec.status,
		LatencyMS: time.Since(start).Milliseconds(), NormalizedPath: norm.Path.Normalized,
		Flags: norm.Normalization, Upstream: up.target.String(),
	})
}

func isWebSocketUpgrade(r *http.Request) bool {
	conn := strings.ToLower(r.Header.Get("Connection"))
	up := strings.ToLower(r.Header.Get("Upgrade"))
	return strings.Contains(conn, "upgrade") && up == "websocket"
}

func (rt *Runtime) proxyUpgrade(w http.ResponseWriter, r *http.Request, mgr *Manager, rr *routeRuntime, routeID, host, clientIP, mode string, start time.Time, reqID string) {
	up := rr.pickUpstream()
	remoteTrusted := rt.trusted != nil && rt.trusted.IsTrusted(ParseRemoteAddr(r.RemoteAddr))
	trustedProto := ""
	if remoteTrusted {
		switch strings.ToLower(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto"))) {
		case "https":
			trustedProto = "https"
		case "http":
			trustedProto = "http"
		}
	}
	r.Header.Del("CF-Connecting-IP")
	r.Header.Del("True-Client-IP")
	r.Header.Del("X-Real-IP")
	if clientIP != "" {
		r.Header.Set("X-Forwarded-For", clientIP)
	} else {
		r.Header.Del("X-Forwarded-For")
	}
	r.Header.Set("X-Forwarded-Host", host)
	if r.TLS != nil {
		r.Header.Set("X-Forwarded-Proto", "https")
	} else if trustedProto != "" {
		r.Header.Set("X-Forwarded-Proto", trustedProto)
	} else {
		r.Header.Set("X-Forwarded-Proto", "http")
	}
	r.Header.Set("X-Request-ID", reqID)
	rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
	up.proxy.ServeHTTP(rec, r)
	rt.log.Log(logger.Event{Time: time.Now().UTC().Format(time.RFC3339Nano), RequestID: reqID, RouteID: routeID, Method: r.Method, Host: host, Path: r.URL.Path, ClientIP: clientIP, Action: "proxied_upgrade", Mode: mode, StatusCode: rec.status, LatencyMS: time.Since(start).Milliseconds(), Upstream: up.target.String()})
}

func (rt *Runtime) evaluate(routeID string, rr *routeRuntime, r *http.Request, clientIP string, bodyBytes []byte) (string, *rules.MatchResult, rules.Normalized) {
	req := rules.Request{
		Method:      r.Method,
		Host:        r.Host,
		Path:        r.URL.Path,
		RawQuery:    r.URL.RawQuery,
		Headers:     r.Header,
		ClientIP:    clientIP,
		ContentType: r.Header.Get("Content-Type"),
	}
	if len(bodyBytes) > 0 {
		ct := strings.ToLower(r.Header.Get("Content-Type"))
		// Multipart is pre-extracted by handler into inspect text.
		if strings.Contains(ct, "multipart/form-data") {
			req.BodyText = string(bodyBytes)
		} else if strings.Contains(ct, "json") || (len(bodyBytes) > 0 && (bodyBytes[0] == '{' || bodyBytes[0] == '[')) {
			req.BodyText = string(bodyBytes)
			req.BodyJSON = bodyBytes
		} else {
			req.BodyText = string(bodyBytes)
		}
	}

	matches, norm := rt.engine.Evaluate(rr.policies, req)
	// Semantics: log continues evaluation; allow/block/challenge are terminal.
	var firstLog *rules.MatchResult
	for i := range matches {
		m := matches[i]
		cp := m
		switch m.Action {
		case rules.ActionBlock, rules.ActionChallenge, rules.ActionAllow:
			return string(m.Action), &cp, norm
		case rules.ActionLog:
			if firstLog == nil {
				firstLog = &cp
			}
			// continue evaluation
		default:
			return string(m.Action), &cp, norm
		}
	}
	if firstLog != nil {
		return "log", firstLog, norm
	}
	return "allow", nil, norm
}

func writeJSON(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

type statusRecorder struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (sr *statusRecorder) WriteHeader(code int) {
	if sr.wroteHeader {
		return
	}
	sr.status = code
	sr.wroteHeader = true
	sr.ResponseWriter.WriteHeader(code)
}

func (sr *statusRecorder) Write(b []byte) (int, error) {
	if !sr.wroteHeader {
		sr.WriteHeader(http.StatusOK)
	}
	return sr.ResponseWriter.Write(b)
}

func decodeBodyForInspection(encoding string, body []byte, maxBytes int64) ([]byte, error) {
	enc := strings.TrimSpace(strings.ToLower(encoding))
	if enc == "" || enc == "identity" {
		return body, nil
	}
	var r io.ReadCloser
	var err error
	switch enc {
	case "gzip", "x-gzip":
		r, err = gzip.NewReader(bytes.NewReader(body))
	case "deflate":
		r, err = zlib.NewReader(bytes.NewReader(body))
	default:
		return nil, fmt.Errorf("unsupported_content_encoding:%s", enc)
	}
	if err != nil {
		return nil, fmt.Errorf("invalid:%w", err)
	}
	defer r.Close()
	limited := io.LimitReader(r, maxBytes+1)
	out, err := io.ReadAll(limited)
	if err != nil {
		return nil, fmt.Errorf("invalid:%w", err)
	}
	if int64(len(out)) > maxBytes {
		return nil, fmt.Errorf("too_large")
	}
	return out, nil
}
