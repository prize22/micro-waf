// Package config defines the Micro-WAF configuration schema, strict YAML
// loading, and load-time validation.
//
// Validation discipline (Stage 1 contract):
//
//   - Unknown YAML fields (at any depth) and duplicate mapping keys are
//     rejected at decode time.
//   - Enum-like fields (default_mode, route mode, rule action, rule target)
//     are checked against closed vocabularies.
//   - Every regex in every policy is compiled before the configuration is
//     accepted (see internal/rules).
//   - Duplicate route keys, duplicate rule IDs, and duplicate upstream URLs
//     are rejected.
//
// Nothing reaches the caller unless the whole document is valid; this is
// the guarantee Stage 3's atomic hot-reload is built on.
package config

import (
	"github.com/prize22/micro-waf/internal/rules"
	"time"
)

const (
	// DefaultMaxBodyBytes is the request body cap applied when a route does
	// not override max_body_bytes.
	DefaultMaxBodyBytes int64 = 10 << 20 // 10 MiB

	// DefaultUpstreamTimeoutSeconds is the total upstream response timeout
	// selected when upstream_tls.timeout_seconds is omitted.
	DefaultUpstreamTimeoutSeconds = 30

	// DefaultUpstreamHandshakeTimeoutSeconds is the upstream TLS handshake
	// timeout selected when upstream_tls.handshake_timeout_seconds is
	// omitted.
	DefaultUpstreamHandshakeTimeoutSeconds = 10

	// DefaultMaxDecodeRounds bounds iterative percent-decoding.
	DefaultMaxDecodeRounds = 3
	// MaxDecodeRoundsLimit is the hard upper bound for max_decode_rounds.
	MaxDecodeRoundsLimit = 16
	// DefaultMaxJSONDepth bounds JSON nesting during value extraction.
	DefaultMaxJSONDepth = 20
	// MaxJSONDepthLimit is the hard upper bound for max_json_depth.
	MaxJSONDepthLimit = 256
	// DefaultMaxJSONValues bounds extracted JSON scalar values.
	DefaultMaxJSONValues = 256
	// MaxJSONValuesLimit is the hard upper bound for max_json_values.
	MaxJSONValuesLimit = 10000
	// DefaultMaxJSONBytes bounds total bytes of extracted JSON values.
	DefaultMaxJSONBytes = 64 * 1024
	// MaxJSONBytesLimit is the hard upper bound for max_json_bytes.
	MaxJSONBytesLimit = 4 * 1024 * 1024
)

// Enforcement modes.
const (
	// ModeMonitor inspects and logs but never blocks — the safe rollout
	// posture.
	ModeMonitor = "monitor"
	// ModeEnforce applies blocking actions.
	ModeEnforce = "enforce"
)

// DefaultMode is applied when neither default_mode nor a route's own mode
// is set.
const DefaultMode = ModeEnforce

// Engine selects the detection backend.
const (
	EngineNative    = "native"
	EngineCorazaCRS = "coraza+crs"
	EngineHybrid    = "hybrid"
)

// FailMode controls behavior on engine/inspection errors.
const (
	FailClosed = "closed"
	FailOpen   = "open"
)

// Config is the root configuration document.
type Config struct {
	// DefaultMode is the fleet-wide enforcement mode; routes may override
	// it with their own mode.
	DefaultMode string `yaml:"default_mode,omitempty"`

	// Engine selects detection backend: native (default), coraza+crs, hybrid.
	Engine string `yaml:"engine,omitempty"`

	// FailMode controls engine/inspection/backend fault handling: closed (default) or open.
	FailMode string `yaml:"fail_mode,omitempty"`

	// DisabledRuleIDs disables native rule IDs and/or Coraza/CRS rule IDs by exact ID.
	DisabledRuleIDs []string `yaml:"disabled_rule_ids,omitempty"`

	// MaxInflight limits concurrent in-flight requests globally (0 = disabled).
	MaxInflight int `yaml:"max_inflight,omitempty"`
	// MaxBodyBytesGlobal limits total bytes buffered across concurrent requests (0 = disabled).
	MaxBodyBytesGlobal int64 `yaml:"max_body_bytes_global,omitempty"`

	Server ServerConfig `yaml:"server"`

	UpstreamTLS UpstreamTLS `yaml:"upstream_tls"`

	// TrustedProxies lists CIDRs whose X-Forwarded-For / CF-Connecting-IP
	// headers this WAF trusts. Empty when the WAF faces clients directly
	// (topology 1); populated when running behind a CDN/LB (topology 2).
	TrustedProxies []string `yaml:"trusted_proxies,omitempty"`

	// Normalizer bounds anti-evasion decoding and JSON extraction.
	// Zero values select safe defaults.
	Normalizer NormalizerConfig `yaml:"normalizer,omitempty"`

	Policies []rules.Policy `yaml:"policies,omitempty"`

	Routes []Route `yaml:"routes"`
}

// NormalizerConfig bounds request normalization and extraction.
type NormalizerConfig struct {
	// MaxDecodeRounds bounds iterative percent-decoding (default 3, max 16).
	MaxDecodeRounds int `yaml:"max_decode_rounds,omitempty"`
	// MaxJSONDepth bounds JSON nesting (default 20, max 256).
	MaxJSONDepth int `yaml:"max_json_depth,omitempty"`
	// MaxJSONValues bounds extracted JSON scalar values (default 256).
	MaxJSONValues int `yaml:"max_json_values,omitempty"`
	// MaxJSONBytes bounds total bytes of extracted JSON values (default 65536).
	MaxJSONBytes int `yaml:"max_json_bytes,omitempty"`
}

// ServerConfig describes the edge listener topology.
type ServerConfig struct {
	// HTTPListen is the plaintext listener (e.g. ":80" or ":8080").
	// Required in every topology.
	HTTPListen string `yaml:"http_listen"`

	// HTTPSListen enables direct TLS termination (topology 1), e.g. ":443".
	// Leave empty when running behind a CDN/LB (topology 2).
	HTTPSListen string `yaml:"https_listen,omitempty"`

	// RedirectHTTPToHTTPS answers the plaintext listener with 308 redirects
	// to the HTTPS listener. Requires full TLS termination to be
	// configured.
	RedirectHTTPToHTTPS bool `yaml:"redirect_http_to_https,omitempty"`

	// AdminListen binds /healthz, /readyz, /metrics on a separate internal
	// listener (recommended). When empty, these endpoints are not exposed
	// on the public data-plane listener.
	AdminListen string `yaml:"admin_listen,omitempty"`

	// TLS configures direct TLS termination mode.
	// mode: disabled|manual|acme (empty => inferred from legacy fields).
	TLS TLSConfig `yaml:"tls,omitempty"`

	// TLSCertFile and TLSKeyFile are manual PEM material; both or neither,
	// and mutually exclusive with ACME. Legacy/compat fields; prefer server.tls.
	TLSCertFile string      `yaml:"tls_cert_file,omitempty"`
	TLSKeyFile  string      `yaml:"tls_key_file,omitempty"`
	ACME        *ACMEConfig `yaml:"acme,omitempty"`
}

// TLSConfig controls direct TLS termination.
type TLSConfig struct {
	// Mode: disabled, manual, or acme. Empty means infer from legacy fields.
	Mode string `yaml:"mode,omitempty"`
	// CertFile/KeyFile for manual mode.
	CertFile string `yaml:"cert_file,omitempty"`
	KeyFile  string `yaml:"key_file,omitempty"`
	// ACME settings for acme mode.
	ACME *ACMEConfig `yaml:"acme,omitempty"`
}

// ACMEConfig enables automatic certificate issuance per host (wired in
// Stage 4; validated here).
type ACMEConfig struct {
	Enabled  bool   `yaml:"enabled"`
	Email    string `yaml:"email,omitempty"`
	CacheDir string `yaml:"cache_dir,omitempty"`
}

// UpstreamTLS holds defaults for connections to origins.
type UpstreamTLS struct {
	// TimeoutSeconds is the total upstream timeout; 0 selects the default
	// (30s). Negative values are rejected.
	TimeoutSeconds float64 `yaml:"timeout_seconds,omitempty"`

	// HandshakeTimeoutSeconds bounds the upstream TLS handshake; 0 selects
	// the default (10s). When both are positive, the handshake budget must
	// not exceed the total timeout.
	HandshakeTimeoutSeconds float64 `yaml:"handshake_timeout_seconds,omitempty"`
}

// TimeoutSecondsOrDefault returns the effective total timeout.
func (u UpstreamTLS) TimeoutSecondsOrDefault() time.Duration {
	if u.TimeoutSeconds > 0 {
		return time.Duration(u.TimeoutSeconds * float64(time.Second))
	}
	return time.Duration(DefaultUpstreamTimeoutSeconds) * time.Second
}

// HandshakeTimeoutSecondsOrDefault returns the effective TLS handshake timeout.
func (u UpstreamTLS) HandshakeTimeoutSecondsOrDefault() time.Duration {
	if u.HandshakeTimeoutSeconds > 0 {
		return time.Duration(u.HandshakeTimeoutSeconds * float64(time.Second))
	}
	return time.Duration(DefaultUpstreamHandshakeTimeoutSeconds) * time.Second
}

// RateLimit configures the token bucket applied to a route.
type RateLimit struct {
	// RequestsPerSecond is the refill rate; must be > 0.
	RequestsPerSecond float64 `yaml:"requests_per_second"`

	// Burst is the bucket capacity; 0 selects ceil(requests_per_second).
	Burst int `yaml:"burst,omitempty"`

	// Key selects the bucket key. Supported: "client_ip" (default) or
	// "header:<name>" (uses the named header value, falling back to
	// client_ip when missing/empty).
	Key string `yaml:"key,omitempty"`
}

// Upstream is one origin server behind a route.
type Upstream struct {
	// URL is the origin base URL (http or https). It may carry a base path
	// but no query, fragment, or userinfo.
	URL string `yaml:"url"`

	// Weight selects the upstream for weighted load balancing. Omitted
	// means 1; an explicit 0 drains the upstream (kept in config, never
	// selected). Negative values are rejected.
	Weight *int `yaml:"weight,omitempty"`

	// TLSServerName overrides the SNI / verification name for https
	// upstreams (e.g. dialing an internal name that the origin
	// certificate does not cover).
	TLSServerName string `yaml:"tls_server_name,omitempty"`

	// TLSInsecureSkipVerify disables upstream certificate verification.
	// It defaults to false; only set it per-upstream when unavoidable —
	// the audit log should call it out.
	TLSInsecureSkipVerify bool `yaml:"tls_insecure_skip_verify,omitempty"`
}

// Route maps a normalized host plus a longest path prefix to one or more
// weighted upstreams, with per-route WAF overrides.
type Route struct {
	// Host is a bare lowercase hostname or a "*.example.com" wildcard.
	// The wildcard matches subdomains at any depth but not the apex.
	Host string `yaml:"host"`

	// PathPrefix is the literal path prefix ("/" matches everything).
	// Matching is boundary-aware: "/api" matches "/api", "/api/", and
	// "/api/users", but not "/apifoo".
	PathPrefix string `yaml:"path_prefix"`

	// Mode overrides default_mode for this route.
	Mode string `yaml:"mode,omitempty"`

	// MaxBodyBytes overrides DefaultMaxBodyBytes; 0 selects the default.
	MaxBodyBytes int64 `yaml:"max_body_bytes,omitempty"`

	// RateLimit overrides the route's token bucket.
	RateLimit *RateLimit `yaml:"rate_limit,omitempty"`

	// Policies lists top-level policy names applied to this route. Empty
	// means the route is not inspected.
	Policies []string `yaml:"policies,omitempty"`

	// Upstreams is the weighted origin pool (at least one).
	Upstreams []Upstream `yaml:"upstreams"`
}

// ResolvedDefaultMode returns default_mode with the built-in fallback
// applied.
func (c *Config) ResolvedDefaultMode() string {
	if c.DefaultMode != "" {
		return c.DefaultMode
	}
	return DefaultMode
}

// EffectiveMode returns the enforcement mode in force for a route.
func (c *Config) EffectiveMode(r *Route) string {
	if r.Mode != "" {
		return r.Mode
	}
	return c.ResolvedDefaultMode()
}

// EffectiveMaxBodyBytes returns the body cap in force for a route.
func (r *Route) EffectiveMaxBodyBytes() int64 {
	if r.MaxBodyBytes > 0 {
		return r.MaxBodyBytes
	}
	return DefaultMaxBodyBytes
}

// ResolvedWeight returns the configured weight with the default of 1
// applied.
func (u *Upstream) ResolvedWeight() int {
	if u.Weight == nil {
		return 1
	}
	return *u.Weight
}

// RuleCount returns the total number of rules across all policies.
func (c *Config) RuleCount() int {
	n := 0
	for _, p := range c.Policies {
		n += len(p.Rules)
	}
	return n
}
