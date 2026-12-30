package config

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/prize22/micro-waf/internal/rules"
)

// ValidationError aggregates every configuration problem found in one
// pass, so operators can fix the whole document at once instead of chasing
// one error per reload.
type ValidationError struct {
	Issues []string
}

func (e *ValidationError) Error() string {
	return fmt.Sprintf("invalid configuration (%d issue(s)):\n  - %s",
		len(e.Issues), strings.Join(e.Issues, "\n  - "))
}

type validator struct {
	issues []string
}

func (v *validator) addf(format string, args ...any) {
	v.issues = append(v.issues, fmt.Sprintf(format, args...))
}

// Validate checks a decoded configuration and returns a *ValidationError
// listing every issue, or nil when the configuration is fully valid.
func Validate(cfg *Config) error {
	v := &validator{}

	v.validateModes(cfg)
	v.validateEngineFailMode(cfg)
	v.validateLimits(cfg)
	v.validateServer(&cfg.Server)
	v.validateTrustedProxies(cfg.TrustedProxies)
	v.validateUpstreamTLS(&cfg.UpstreamTLS)
	v.validateNormalizer(&cfg.Normalizer)

	for _, iss := range rules.ValidateAll(cfg.Policies) {
		v.addf("policies: %s", iss)
	}

	v.validateRoutes(cfg)

	if len(v.issues) > 0 {
		return &ValidationError{Issues: v.issues}
	}
	return nil
}

func (v *validator) validateRateLimitKey(field, key string) {
	if key == "" || key == "client_ip" {
		return
	}
	if strings.HasPrefix(strings.ToLower(key), "header:") {
		name := strings.TrimSpace(key[len("header:"):])
		if name == "" {
			v.addf("%s: header:<name> requires a header name", field)
			return
		}
		// reuse simple header token check
		for _, c := range name {
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
				v.addf("%s: header name %q contains invalid character %q", field, name, string(c))
				return
			}
		}
		return
	}
	v.addf("%s: %q is not supported (want \"client_ip\" or \"header:<name>\")", field, key)
}

func (v *validator) validateNormalizer(n *NormalizerConfig) {
	if n.MaxDecodeRounds < 0 || n.MaxDecodeRounds > MaxDecodeRoundsLimit {
		v.addf("normalizer.max_decode_rounds: must be between 0 and %d (0 selects default %d)", MaxDecodeRoundsLimit, DefaultMaxDecodeRounds)
	}
	if n.MaxJSONDepth < 0 || n.MaxJSONDepth > MaxJSONDepthLimit {
		v.addf("normalizer.max_json_depth: must be between 0 and %d (0 selects default %d)", MaxJSONDepthLimit, DefaultMaxJSONDepth)
	}
	if n.MaxJSONValues < 0 || n.MaxJSONValues > MaxJSONValuesLimit {
		v.addf("normalizer.max_json_values: must be between 0 and %d (0 selects default %d)", MaxJSONValuesLimit, DefaultMaxJSONValues)
	}
	if n.MaxJSONBytes < 0 || n.MaxJSONBytes > MaxJSONBytesLimit {
		v.addf("normalizer.max_json_bytes: must be between 0 and %d (0 selects default %d)", MaxJSONBytesLimit, DefaultMaxJSONBytes)
	}
}

func (v *validator) validateModes(cfg *Config) {
	switch cfg.DefaultMode {
	case "", ModeMonitor, ModeEnforce:
	default:
		v.addf("default_mode: %q is not valid (want %q or %q)", cfg.DefaultMode, ModeMonitor, ModeEnforce)
	}
	for i := range cfg.Routes {
		switch cfg.Routes[i].Mode {
		case "", ModeMonitor, ModeEnforce:
		default:
			v.addf("routes[%d].mode: %q is not valid (want %q or %q)", i, cfg.Routes[i].Mode, ModeMonitor, ModeEnforce)
		}
	}
}

func (v *validator) validateEngineFailMode(cfg *Config) {
	switch cfg.Engine {
	case "", EngineNative, EngineCorazaCRS, EngineHybrid:
	default:
		v.addf("engine: %q is not valid (want %q, %q, or %q)", cfg.Engine, EngineNative, EngineCorazaCRS, EngineHybrid)
	}
	if cfg.Engine == EngineCorazaCRS || cfg.Engine == EngineHybrid {
		v.addf("engine: %q requested but Coraza/CRS engine is not built into this binary (offline CRS bundle not embedded in this build); use %q or build with coraza support", cfg.Engine, EngineNative)
	}
	switch cfg.FailMode {
	case "", FailClosed, FailOpen:
	default:
		v.addf("fail_mode: %q is not valid (want %q or %q)", cfg.FailMode, FailClosed, FailOpen)
	}
	seen := map[string]bool{}
	for i, id := range cfg.DisabledRuleIDs {
		id = strings.TrimSpace(id)
		if id == "" {
			v.addf("disabled_rule_ids[%d]: empty", i)
			continue
		}
		if seen[id] {
			v.addf("disabled_rule_ids[%d]: duplicate %q", i, id)
			continue
		}
		seen[id] = true
	}
}

func (v *validator) validateLimits(cfg *Config) {
	if cfg.MaxInflight < 0 {
		v.addf("max_inflight: must be >= 0")
	}
	if cfg.MaxBodyBytesGlobal < 0 {
		v.addf("max_body_bytes_global: must be >= 0")
	}
}

func (v *validator) validateServer(s *ServerConfig) {
	if s.HTTPListen == "" {
		v.addf("server.http_listen: required")
	} else {
		validateListenAddr(v, "server.http_listen", s.HTTPListen)
	}
	if s.HTTPSListen != "" {
		validateListenAddr(v, "server.https_listen", s.HTTPSListen)
	}
	if s.AdminListen != "" {
		validateListenAddr(v, "server.admin_listen", s.AdminListen)
	}

	// Resolve TLS mode (explicit or inferred from legacy fields).
	mode := strings.ToLower(strings.TrimSpace(s.TLS.Mode))
	switch mode {
	case "", "disabled", "manual", "acme":
	default:
		v.addf("server.tls.mode: %q is not valid (want disabled, manual, or acme)", s.TLS.Mode)
	}

	// Merge legacy + new TLS fields.
	certFile := s.TLS.CertFile
	keyFile := s.TLS.KeyFile
	if certFile == "" {
		certFile = s.TLSCertFile
	}
	if keyFile == "" {
		keyFile = s.TLSKeyFile
	}
	if certFile != "" && s.TLS.CertFile != "" && s.TLSCertFile != "" && certFile != s.TLSCertFile {
		v.addf("server.tls.cert_file conflicts with server.tls_cert_file")
	}
	if keyFile != "" && s.TLS.KeyFile != "" && s.TLSKeyFile != "" && keyFile != s.TLSKeyFile {
		v.addf("server.tls.key_file conflicts with server.tls_key_file")
	}
	certSet := certFile != ""
	keySet := keyFile != ""
	if certSet && !keySet {
		v.addf("server.tls: cert_file set but key_file is missing")
	}
	if keySet && !certSet {
		v.addf("server.tls: key_file set but cert_file is missing")
	}

	acmeCfg := s.TLS.ACME
	legacyACME := s.ACME
	acmeEnabled := (acmeCfg != nil && acmeCfg.Enabled) || (legacyACME != nil && legacyACME.Enabled)
	if acmeCfg != nil && acmeCfg.Enabled && legacyACME != nil && legacyACME.Enabled {
		// both enabled is redundant but not ambiguous; prefer new
	}
	if acmeCfg != nil {
		if acmeCfg.Enabled {
			if !strings.Contains(acmeCfg.Email, "@") {
				v.addf("server.tls.acme.email: required and must look like an email address when ACME is enabled")
			}
		} else if acmeCfg.Email != "" || acmeCfg.CacheDir != "" {
			v.addf("server.tls.acme: email and cache_dir must be empty when enabled is false")
		}
	}
	if legacyACME != nil {
		if legacyACME.Enabled {
			if !strings.Contains(legacyACME.Email, "@") {
				v.addf("server.acme.email: required and must look like an email address when ACME is enabled")
			}
		} else if legacyACME.Email != "" || legacyACME.CacheDir != "" {
			v.addf("server.acme: email and cache_dir must be empty when enabled is false")
		}
	}
	if acmeEnabled && certSet {
		v.addf("server.tls: cannot combine ACME with manual cert/key")
	}

	if mode == "" {
		if acmeEnabled {
			mode = "acme"
		} else if certSet {
			mode = "manual"
		} else {
			mode = "disabled"
		}
	}

	switch mode {
	case "disabled":
		if s.HTTPSListen != "" {
			v.addf("server.tls.mode is disabled but server.https_listen is set (use disabled mode behind an external TLS terminator, or configure TLS)")
		}
		if s.RedirectHTTPToHTTPS {
			v.addf("server.redirect_http_to_https requires TLS termination (tls.mode manual/acme and https_listen)")
		}
		if certSet || acmeEnabled {
			v.addf("server.tls: certificate material provided but tls.mode is disabled")
		}
	case "manual":
		if !certSet || !keySet {
			v.addf("server.tls.mode manual requires cert_file and key_file")
		}
		if s.HTTPSListen == "" {
			v.addf("server.tls.mode manual requires server.https_listen")
		}
		if s.RedirectHTTPToHTTPS && s.HTTPSListen == "" {
			v.addf("server.redirect_http_to_https requires server.https_listen")
		}
	case "acme":
		if !acmeEnabled {
			v.addf("server.tls.mode acme requires server.tls.acme.enabled (or legacy server.acme.enabled)")
		}
		if s.HTTPSListen == "" {
			v.addf("server.tls.mode acme requires server.https_listen")
		}
	}

	// Redirect requires an HTTPS listener to point at.
	if s.RedirectHTTPToHTTPS && s.HTTPSListen == "" {
		v.addf("server.redirect_http_to_https requires server.https_listen")
	}
}

func validateListenAddr(v *validator, field, addr string) {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		v.addf("%s: %q is not a valid listen address (want host:port or :port)", field, addr)
		return
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		v.addf("%s: port %q is not a valid port number", field, port)
	}
}

func (v *validator) validateTrustedProxies(proxies []string) {
	for i, p := range proxies {
		if strings.TrimSpace(p) == "" {
			v.addf("trusted_proxies[%d]: empty entry", i)
			continue
		}
		_, ipnet, err := net.ParseCIDR(p)
		if err != nil {
			v.addf("trusted_proxies[%d]: %q is not a valid CIDR block", i, p)
			continue
		}
		switch ipnet.String() {
		case "0.0.0.0/0", "::/0":
			v.addf("trusted_proxies[%d]: %s would make every client a trusted proxy (X-Forwarded-For spoofing); enumerate explicit ranges", i, ipnet)
		}
	}
}

func (v *validator) validateUpstreamTLS(u *UpstreamTLS) {
	if u.TimeoutSeconds < 0 {
		v.addf("upstream_tls.timeout_seconds: must be >= 0 (0 selects the %ds default)", DefaultUpstreamTimeoutSeconds)
	}
	if u.HandshakeTimeoutSeconds < 0 {
		v.addf("upstream_tls.handshake_timeout_seconds: must be >= 0 (0 selects the %ds default)", DefaultUpstreamHandshakeTimeoutSeconds)
	}
	if u.TimeoutSeconds > 0 && u.HandshakeTimeoutSeconds > u.TimeoutSeconds {
		v.addf("upstream_tls.handshake_timeout_seconds (%g) must not exceed timeout_seconds (%g)", u.HandshakeTimeoutSeconds, u.TimeoutSeconds)
	}
}

func (v *validator) validateRoutes(cfg *Config) {
	if len(cfg.Routes) == 0 {
		v.addf("routes: at least one route is required")
		return
	}

	policyNames := make(map[string]bool, len(cfg.Policies))
	for _, p := range cfg.Policies {
		policyNames[p.Name] = true
	}

	type routeKey struct{ host, prefix string }
	seenRoutes := map[routeKey]int{}

	for i := range cfg.Routes {
		r := &cfg.Routes[i]
		at := fmt.Sprintf("routes[%d]", i)

		if r.Host == "" {
			v.addf("%s.host: required", at)
		} else {
			v.validateHost(at+".host", r.Host)
		}

		if r.PathPrefix == "" {
			v.addf("%s.path_prefix: required (use \"/\" to match all paths)", at)
		} else {
			v.validatePathPrefix(at+".path_prefix", r.PathPrefix)
		}

		key := routeKey{host: strings.ToLower(r.Host), prefix: normalizePrefix(r.PathPrefix)}
		if j, ok := seenRoutes[key]; ok {
			v.addf("%s: duplicate route for host %q path_prefix %q (already defined at routes[%d])", at, r.Host, r.PathPrefix, j)
		}
		seenRoutes[key] = i

		if r.MaxBodyBytes < 0 {
			v.addf("%s.max_body_bytes: must be >= 0 (0 selects the %d-byte default)", at, DefaultMaxBodyBytes)
		}

		if r.RateLimit != nil {
			if r.RateLimit.RequestsPerSecond <= 0 {
				v.addf("%s.rate_limit.requests_per_second: must be > 0", at)
			}
			if r.RateLimit.Burst < 0 {
				v.addf("%s.rate_limit.burst: must be >= 0 (0 selects ceil(requests_per_second))", at)
			}
			v.validateRateLimitKey(at+".rate_limit.key", r.RateLimit.Key)
		}

		seenPolicyRef := map[string]bool{}
		for j, name := range r.Policies {
			if !policyNames[name] {
				v.addf("%s.policies[%d]: unknown policy %q (not defined in the top-level policies list)", at, j, name)
			}
			if seenPolicyRef[name] {
				v.addf("%s.policies[%d]: duplicate policy reference %q", at, j, name)
			}
			seenPolicyRef[name] = true
		}

		if len(r.Upstreams) == 0 {
			v.addf("%s.upstreams: at least one upstream is required", at)
		}
		seenURLs := map[string]bool{}
		totalWeight := 0
		for j := range r.Upstreams {
			u := &r.Upstreams[j]
			uat := fmt.Sprintf("%s.upstreams[%d]", at, j)
			v.validateUpstream(uat, u)

			key := upstreamKey(u.URL)
			if seenURLs[key] {
				v.addf("%s: duplicate upstream URL %q (already listed in this route; weights cannot disambiguate identical origins)", uat, u.URL)
			}
			seenURLs[key] = true

			if u.Weight != nil && *u.Weight < 0 {
				v.addf("%s.weight: must be >= 0 (0 drains the upstream; omit the field for weight 1)", uat)
			}
			totalWeight += u.ResolvedWeight()
		}
		if len(r.Upstreams) > 0 && totalWeight <= 0 {
			v.addf("%s.upstreams: total weight must be > 0 (every upstream would be drained)", at)
		}
	}
}

func (v *validator) validateHost(field, raw string) {
	if raw != strings.ToLower(raw) {
		v.addf("%s: %q must be lowercase (request-time Host matching is case-insensitive, but configuration is normalized explicitly)", field, raw)
		return
	}
	if raw == "*" || (strings.HasPrefix(raw, "*") && !strings.HasPrefix(raw, "*.")) {
		v.addf("%s: %q is not a valid wildcard (only the \"*.example.com\" form is supported)", field, raw)
		return
	}
	if strings.ContainsAny(raw, " \t:/\\?#@[]") || strings.ContainsRune(raw, '%') {
		v.addf("%s: %q must be a bare hostname or *.wildcard (no scheme, port, path, userinfo, or whitespace)", field, raw)
		return
	}

	name := raw
	if strings.HasPrefix(name, "*.") {
		name = strings.TrimPrefix(name, "*.")
		if name == "" {
			v.addf("%s: %q needs a domain after the \"*.\" wildcard prefix", field, raw)
			return
		}
	}
	if strings.HasSuffix(name, ".") {
		v.addf("%s: %q must not carry a trailing dot (the FQDN root dot is a request-time normalization concern)", field, raw)
		return
	}
	if len(name) > 253 {
		v.addf("%s: %q exceeds the 253-character hostname limit", field, raw)
		return
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) < 1 || len(label) > 63 {
			v.addf("%s: %q has a label of invalid length", field, raw)
			return
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			v.addf("%s: %q has a label that starts or ends with a hyphen", field, raw)
			return
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				v.addf("%s: %q contains characters outside [a-z0-9-] in label %q", field, raw, label)
				return
			}
		}
	}
}

func (v *validator) validatePathPrefix(field, p string) {
	if !strings.HasPrefix(p, "/") {
		v.addf("%s: %q must start with \"/\" (use \"/\" for a catch-all prefix)", field, p)
		return
	}
	if strings.ContainsAny(p, " \t?#\\") || strings.ContainsRune(p, '%') ||
		strings.Contains(p, "//") || strings.Contains(p, "..") {
		v.addf("%s: %q contains whitespace, query/fragment markers, percent-encoding, \"//\", or \"..\", which are not allowed in a route prefix", field, p)
		return
	}
	if strings.ContainsFunc(p, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		v.addf("%s: %q contains control characters", field, p)
		return
	}
	if p != "/" && strings.HasSuffix(p, "/") {
		v.addf("%s: %q must not end with \"/\" (write \"/api\", not \"/api/\")", field, p)
	}
}

func (v *validator) validateUpstream(field string, u *Upstream) {
	if u.URL == "" {
		v.addf("%s.url: required", field)
		return
	}
	parsed, err := url.Parse(u.URL)
	if err != nil {
		v.addf("%s.url: %q is not a valid URL", field, u.URL)
		return
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		v.addf("%s.url: scheme must be http or https (got %q)", field, parsed.Scheme)
		return
	}
	if parsed.User != nil {
		v.addf("%s.url: must not embed credentials (userinfo) — secrets in configuration leak into logs and process listings", field)
		return
	}
	if parsed.Host == "" {
		v.addf("%s.url: %q is missing a host", field, u.URL)
		return
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		v.addf("%s.url: must not carry a query string or fragment (request paths belong to the route, not the origin)", field)
		return
	}

	if parsed.Scheme == "http" {
		if u.TLSServerName != "" {
			v.addf("%s.tls_server_name: has no effect on an http:// upstream", field)
		}
		if u.TLSInsecureSkipVerify {
			v.addf("%s.tls_insecure_skip_verify: has no effect on an http:// upstream", field)
		}
	}
	if u.TLSServerName != "" && strings.ContainsAny(u.TLSServerName, " \t/\\") {
		v.addf("%s.tls_server_name: %q is not a bare hostname", field, u.TLSServerName)
	}
}

// normalizePrefix strips a trailing slash (except for the root prefix).
func normalizePrefix(p string) string {
	if p != "/" {
		p = strings.TrimRight(p, "/")
	}
	if p == "" {
		p = "/"
	}
	return p
}

// upstreamKey normalizes an origin URL for duplicate detection: lowercase
// scheme+host, trailing path slash removed.
func upstreamKey(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	path := strings.TrimSuffix(parsed.Path, "/")
	return strings.ToLower(parsed.Scheme) + "://" + strings.ToLower(parsed.Host) + path
}
