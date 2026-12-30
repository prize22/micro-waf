package config_test

import (
	"strings"
	"testing"

	"github.com/prize22/micro-waf/internal/config"
)

const minimal = `server:
  http_listen: ":8080"
routes:
  - host: app.example.com
    path_prefix: /
    upstreams:
      - url: http://127.0.0.1:3000
`

const baseRoutes = `  - host: app.example.com
    path_prefix: /
    upstreams:
      - url: http://127.0.0.1:3000
`

func parseOK(t *testing.T, doc string) *config.Config {
	t.Helper()
	cfg, err := config.Parse([]byte(doc))
	if err != nil {
		t.Fatalf("expected config to be valid, got error: %v", err)
	}
	return cfg
}

func parseFail(t *testing.T, doc string, wants ...string) {
	t.Helper()
	_, err := config.Parse([]byte(doc))
	if err == nil {
		t.Fatalf("expected validation error, got none")
	}
	for _, w := range wants {
		if !strings.Contains(err.Error(), w) {
			t.Fatalf("expected error to contain %q, got: %v", w, err)
		}
	}
}

func replaceOne(t *testing.T, doc, old, new string) string {
	t.Helper()
	if !strings.Contains(doc, old) {
		t.Fatalf("test fixture bug: %q not present in document", old)
	}
	return strings.Replace(doc, old, new, 1)
}

func withServer(serverFields string) string {
	return "server:\n" + serverFields + "\nroutes:\n" + baseRoutes
}

func withTop(extra string) string {
	return "server:\n  http_listen: \":80\"\n" + extra + "\nroutes:\n" + baseRoutes
}

func TestParseMinimalValid(t *testing.T) {
	cfg := parseOK(t, minimal)
	if got := cfg.ResolvedDefaultMode(); got != config.ModeEnforce {
		t.Errorf("ResolvedDefaultMode() = %q, want %q", got, config.ModeEnforce)
	}
	r := &cfg.Routes[0]
	if got := cfg.EffectiveMode(r); got != config.ModeEnforce {
		t.Errorf("EffectiveMode() = %q, want enforce", got)
	}
	if got := r.EffectiveMaxBodyBytes(); got != config.DefaultMaxBodyBytes {
		t.Errorf("EffectiveMaxBodyBytes() = %d, want %d", got, config.DefaultMaxBodyBytes)
	}
	if got := r.Upstreams[0].ResolvedWeight(); got != 1 {
		t.Errorf("ResolvedWeight() = %d, want 1 (omitted weight defaults to 1)", got)
	}
}

func TestParseRejectsUnknownTopLevelField(t *testing.T) {
	parseFail(t, minimal+"\nunknown_field: 1\n", "unknown_field")
}

func TestParseRejectsUnknownNestedField(t *testing.T) {
	doc := replaceOne(t, minimal, `  http_listen: ":8080"`, "  http_listen: \":8080\"\n  bogus_key: 1")
	parseFail(t, doc, "bogus_key")
}

func TestParseRejectsDuplicateYAMLKeys(t *testing.T) {
	doc := replaceOne(t, minimal, `  http_listen: ":8080"`, "  http_listen: \":8080\"\n  http_listen: \":9090\"")
	parseFail(t, doc, "http_listen")
}

func TestParseRejectsTrailingContent(t *testing.T) {
	parseFail(t, minimal+"\n---\nserver:\n  http_listen: \":99\"\n", "trailing")
}

func TestServerValidation(t *testing.T) {
	cases := []struct {
		name   string
		fields string
		wants  []string
	}{
		{
			name:   "redirect without TLS termination",
			fields: "  http_listen: \":80\"\n  redirect_http_to_https: true\n",
			wants:  []string{"redirect_http_to_https", "requires TLS termination"},
		},
		{
			name:   "https_listen without certificate source",
			fields: "  http_listen: \":80\"\n  https_listen: \":443\"\n",
			wants:  []string{"https_listen", "disabled"},
		},
		{
			name:   "cert without key",
			fields: "  http_listen: \":80\"\n  https_listen: \":443\"\n  tls_cert_file: /etc/waf/cert.pem\n",
			wants:  []string{"key_file is missing"},
		},
		{
			name:   "ACME combined with manual certs",
			fields: "  http_listen: \":80\"\n  https_listen: \":443\"\n  tls_cert_file: /etc/waf/cert.pem\n  tls_key_file: /etc/waf/key.pem\n  acme:\n    enabled: true\n    email: ops@example.com\n",
			wants:  []string{"cannot combine ACME"},
		},
		{
			name:   "ACME enabled without email",
			fields: "  http_listen: \":80\"\n  https_listen: \":443\"\n  acme:\n    enabled: true\n",
			wants:  []string{"acme.email"},
		},
		{
			name:   "ACME disabled with leftover settings",
			fields: "  http_listen: \":80\"\n  acme:\n    enabled: false\n    email: ops@example.com\n",
			wants:  []string{"must be empty when enabled is false"},
		},
		{
			name:   "missing http_listen",
			fields: "  redirect_http_to_https: false\n",
			wants:  []string{"http_listen"},
		},
		{
			name:   "bad listen address",
			fields: "  http_listen: \"8080\"\n",
			wants:  []string{"listen address"},
		},
		{
			name:   "tls mode disabled rejects https listen",
			fields: "  http_listen: \":80\"\n  https_listen: \":443\"\n  tls:\n    mode: disabled\n",
			wants:  []string{"disabled", "https_listen"},
		},
		{
			name:   "tls mode invalid",
			fields: "  http_listen: \":80\"\n  tls:\n    mode: bogon\n",
			wants:  []string{"tls.mode"},
		},
		{
			name:   "port out of range",
			fields: "  http_listen: \":99999\"\n",
			wants:  []string{"not a valid port number"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parseFail(t, withServer(tc.fields), tc.wants...)
		})
	}
}

func TestTrustedProxiesValidation(t *testing.T) {
	cases := []struct {
		name  string
		extra string
		wants []string
	}{
		{"bad CIDR", "trusted_proxies:\n  - 10.0.0.0/33\n", []string{"not a valid CIDR"}},
		{"any-IPv4 catchall", "trusted_proxies:\n  - 0.0.0.0/0\n", []string{"trusted proxy"}},
		{"any-IPv6 catchall", "trusted_proxies:\n  - \"::/0\"\n", []string{"trusted proxy"}},
		{"empty entry", "trusted_proxies:\n  - \"\"\n", []string{"empty entry"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parseFail(t, withTop(tc.extra), tc.wants...)
		})
	}

	t.Run("valid ranges accepted", func(t *testing.T) {
		parseOK(t, withTop("trusted_proxies:\n  - 173.245.48.0/20\n  - 10.0.0.0/8\n"))
	})
}

func TestUpstreamTLSValidation(t *testing.T) {
	t.Run("handshake above total timeout", func(t *testing.T) {
		parseFail(t, withTop("upstream_tls:\n  timeout_seconds: 10\n  handshake_timeout_seconds: 20\n"), "must not exceed")
	})
	t.Run("negative timeout", func(t *testing.T) {
		parseFail(t, withTop("upstream_tls:\n  timeout_seconds: -1\n"), "must be >= 0")
	})
	t.Run("valid", func(t *testing.T) {
		parseOK(t, withTop("upstream_tls:\n  timeout_seconds: 20\n  handshake_timeout_seconds: 5\n"))
	})
}

func TestRouteHostValidation(t *testing.T) {
	cases := []struct {
		name  string
		host  string
		wants []string
	}{
		{"host with port", "app.example.com:443", []string{"bare hostname"}},
		{"host with scheme", "https://app.example.com", []string{"bare hostname"}},
		{"host with path", "app.example.com/api", []string{"bare hostname"}},
		{"host uppercase", "APP.example.com", []string{"lowercase"}},
		{"host trailing dot", "app.example.com.", []string{"trailing dot"}},
		{"host bare wildcard", "*", []string{"wildcard"}},
		{"host wildcard prefix only", "*.", []string{"wildcard"}},
		{"host underscore", "app_example.com", []string{"outside [a-z0-9-]"}},
		{"host hyphen edge", "-app.example.com", []string{"starts or ends with a hyphen"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Hosts are quoted: bare "*" would be a YAML alias indicator
			// and fail at decode time instead of reaching the validator.
			doc := "server:\n  http_listen: \":80\"\nroutes:\n  - host: \"" + tc.host + "\"\n    path_prefix: /\n    upstreams:\n      - url: http://127.0.0.1:3000\n"
			parseFail(t, doc, tc.wants...)
		})
	}

	t.Run("wildcard accepted", func(t *testing.T) {
		doc := "server:\n  http_listen: \":80\"\nroutes:\n  - host: \"*.example.com\"\n    path_prefix: /\n    upstreams:\n      - url: http://127.0.0.1:3000\n"
		parseOK(t, doc)
	})
}

func TestRoutePrefixValidation(t *testing.T) {
	cases := []struct {
		name   string
		prefix string
		wants  []string
	}{
		{"no leading slash", "api", []string{"must start with"}},
		{"traversal segment", "/api/../admin", []string{"not allowed in a route prefix"}},
		{"double slash", "/api//v1", []string{"not allowed in a route prefix"}},
		{"percent encoding", "/api%2Fv1", []string{"not allowed in a route prefix"}},
		{"trailing slash", "/api/", []string{"must not end with"}},
		{"query marker", "/api?", []string{"not allowed in a route prefix"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := "server:\n  http_listen: \":80\"\nroutes:\n  - host: app.example.com\n    path_prefix: " + tc.prefix + "\n    upstreams:\n      - url: http://127.0.0.1:3000\n"
			parseFail(t, doc, tc.wants...)
		})
	}
}

func TestRouteUpstreamValidation(t *testing.T) {
	cases := []struct {
		name  string
		items string
		wants []string
	}{
		{"bad scheme", "      - url: ftp://127.0.0.1:21\n", []string{"scheme must be http or https"}},
		{"userinfo", "      - url: http://user:pass@127.0.0.1:3000\n", []string{"credentials"}},
		{"query string", "      - url: http://127.0.0.1:3000?a=b\n", []string{"query string or fragment"}},
		{"missing host", "      - url: http://\n", []string{"missing a host"}},
		{"empty url", "      - url: \"\"\n", []string{"url: required"}},
		{"tls sni on http upstream", "      - url: http://127.0.0.1:3000\n        tls_server_name: origin.internal\n", []string{"has no effect"}},
		{"negative weight", "      - url: http://127.0.0.1:3000\n        weight: -1\n", []string{"must be >= 0"}},
		{"no upstreams", "", []string{"at least one upstream"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := "server:\n  http_listen: \":80\"\nroutes:\n  - host: app.example.com\n    path_prefix: /\n    upstreams:\n" + tc.items
			parseFail(t, doc, tc.wants...)
		})
	}
}

func TestRouteDuplicateKey(t *testing.T) {
	doc := "server:\n  http_listen: \":80\"\nroutes:\n  - host: app.example.com\n    path_prefix: /\n    upstreams:\n      - url: http://127.0.0.1:3000\n  - host: app.example.com\n    path_prefix: /\n    upstreams:\n      - url: http://127.0.0.2:3000\n"
	parseFail(t, doc, "duplicate route")
}

func TestRouteDuplicateUpstreamURL(t *testing.T) {
	doc := "server:\n  http_listen: \":80\"\nroutes:\n  - host: app.example.com\n    path_prefix: /\n    upstreams:\n      - url: http://127.0.0.1:3000\n      - url: http://127.0.0.1:3000/\n"
	parseFail(t, doc, "duplicate upstream URL")
}

func TestRouteZeroTotalWeight(t *testing.T) {
	doc := "server:\n  http_listen: \":80\"\nroutes:\n  - host: app.example.com\n    path_prefix: /\n    upstreams:\n      - url: http://127.0.0.1:3000\n        weight: 0\n      - url: http://127.0.0.2:3000\n        weight: 0\n"
	parseFail(t, doc, "total weight must be > 0")
}

func TestRoutePolicyReferences(t *testing.T) {
	doc := `server:
  http_listen: ":80"
policies:
  - name: real-policy
    rules:
      - id: r-1
        target: query
        pattern: '(?i)union'
        action: block
routes:
  - host: app.example.com
    path_prefix: /
    policies: [real-policy, real-policy, ghost-policy]
    upstreams:
      - url: http://127.0.0.1:3000
`
	parseFail(t, doc, "unknown policy", "duplicate policy reference")
}

func TestRouteOverrideValidation(t *testing.T) {
	cases := []struct {
		name   string
		fields string
		wants  []string
	}{
		{
			"bad mode",
			"host: app.example.com\n    path_prefix: /\n    mode: block\n    upstreams:\n      - url: http://127.0.0.1:3000\n",
			[]string{"is not valid"},
		},
		{
			"zero rate",
			"host: app.example.com\n    path_prefix: /\n    rate_limit:\n      requests_per_second: 0\n    upstreams:\n      - url: http://127.0.0.1:3000\n",
			[]string{"requests_per_second"},
		},
		{
			"negative burst",
			"host: app.example.com\n    path_prefix: /\n    rate_limit:\n      requests_per_second: 10\n      burst: -1\n    upstreams:\n      - url: http://127.0.0.1:3000\n",
			[]string{"burst"},
		},
		{
			"negative body cap",
			"host: app.example.com\n    path_prefix: /\n    max_body_bytes: -5\n    upstreams:\n      - url: http://127.0.0.1:3000\n",
			[]string{"max_body_bytes"},
		},
		{
			"missing host",
			"path_prefix: /\n    upstreams:\n      - url: http://127.0.0.1:3000\n",
			[]string{"host: required"},
		},
		{
			"missing prefix",
			"host: app.example.com\n    upstreams:\n      - url: http://127.0.0.1:3000\n",
			[]string{"path_prefix: required"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := "server:\n  http_listen: \":80\"\nroutes:\n  - " + tc.fields
			parseFail(t, doc, tc.wants...)
		})
	}
}

func TestDefaultMode(t *testing.T) {
	t.Run("invalid default_mode", func(t *testing.T) {
		parseFail(t, "default_mode: strict\n"+minimal, "default_mode")
	})
	t.Run("route inherits default", func(t *testing.T) {
		cfg := parseOK(t, "default_mode: monitor\n"+minimal)
		if got := cfg.EffectiveMode(&cfg.Routes[0]); got != config.ModeMonitor {
			t.Errorf("EffectiveMode with default monitor = %q, want monitor", got)
		}
	})
	t.Run("route overrides default", func(t *testing.T) {
		doc := "default_mode: monitor\n" + replaceOne(t, minimal, "  path_prefix: /", "  path_prefix: /\n    mode: enforce")
		cfg := parseOK(t, doc)
		if got := cfg.EffectiveMode(&cfg.Routes[0]); got != config.ModeEnforce {
			t.Errorf("route mode override = %q, want enforce", got)
		}
	})
}

func TestPolicyValidationViaConfig(t *testing.T) {
	policyWith := func(rulesYAML string) string {
		return "server:\n  http_listen: \":80\"\npolicies:\n  - name: p1\n    rules:\n" + rulesYAML + "\nroutes:\n" + baseRoutes
	}

	t.Run("bad regex", func(t *testing.T) {
		parseFail(t, policyWith("      - id: r1\n        target: query\n        pattern: '(?i)union('\n        action: block\n"), "RE2")
	})
	t.Run("status code on log", func(t *testing.T) {
		parseFail(t, policyWith("      - id: r1\n        target: query\n        pattern: 'x'\n        action: log\n        status_code: 403\n"), "status_code must not be set")
	})
	t.Run("unknown target", func(t *testing.T) {
		parseFail(t, policyWith("      - id: r1\n        target: headers\n        pattern: 'x'\n        action: block\n"), "target")
	})
	t.Run("duplicate rule id across policies", func(t *testing.T) {
		doc := "server:\n  http_listen: \":80\"\npolicies:\n  - name: p1\n    rules:\n      - id: same\n        target: query\n        pattern: 'x'\n        action: block\n  - name: p2\n    rules:\n      - id: same\n        target: query\n        pattern: 'y'\n        action: log\nroutes:\n" + baseRoutes
		parseFail(t, doc, "duplicate rule id")
	})
	t.Run("missing rule id", func(t *testing.T) {
		parseFail(t, policyWith("      - id: \"\"\n        target: query\n        pattern: 'x'\n        action: block\n"), "missing rule id")
	})
	t.Run("bad policy name", func(t *testing.T) {
		doc := strings.Replace(policyWith("      - id: r1\n        target: query\n        pattern: 'x'\n        action: block\n"), "name: p1", "name: Bad_Name", 1)
		parseFail(t, doc, "name must be lowercase")
	})
}

func TestValidateAggregatesAllIssues(t *testing.T) {
	doc := "server:\n  http_listen: \"8080\"\nroutes:\n  - host: APP.example.com\n    path_prefix: api\n    upstreams:\n      - url: ftp://origin\n"
	_, err := config.Parse([]byte(doc))
	if err == nil {
		t.Fatal("expected validation error")
	}
	for _, w := range []string{"listen address", "lowercase", "must start with", "scheme must be"} {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("aggregated error missing %q; got: %v", w, err)
		}
	}
}

func TestParseFullValidConfig(t *testing.T) {
	doc := `default_mode: monitor
server:
  http_listen: ":80"
trusted_proxies:
  - 173.245.48.0/20
  - 10.0.0.0/8
upstream_tls:
  timeout_seconds: 20
  handshake_timeout_seconds: 5
policies:
  - name: sqli-basic
    rules:
      - id: sqli-1
        target: query
        pattern: '(?i)\bunion\b'
        action: block
        status_code: 403
        exceptions:
          - '(?i)^/health'
routes:
  - host: app.example.com
    path_prefix: /
    mode: enforce
    max_body_bytes: 2048
    rate_limit:
      requests_per_second: 50
      burst: 100
    policies: [sqli-basic]
    upstreams:
      - url: https://origin-1.example.internal
        weight: 3
        tls_server_name: origin-1.internal
      - url: http://10.0.0.5:8080
        weight: 0
  - host: "*.example.com"
    path_prefix: /api
    upstreams:
      - url: http://127.0.0.1:4000
`
	cfg := parseOK(t, doc)

	if got := cfg.EffectiveMode(&cfg.Routes[0]); got != config.ModeEnforce {
		t.Errorf("route 0 mode = %q, want enforce (explicit override)", got)
	}
	if got := cfg.EffectiveMode(&cfg.Routes[1]); got != config.ModeMonitor {
		t.Errorf("route 1 mode = %q, want monitor (inherited default)", got)
	}
	if got := cfg.Routes[0].Upstreams[0].ResolvedWeight(); got != 3 {
		t.Errorf("upstream weight = %d, want 3", got)
	}
	if got := cfg.Routes[0].Upstreams[1].ResolvedWeight(); got != 0 {
		t.Errorf("drained upstream weight = %d, want 0", got)
	}
	if got := cfg.Routes[1].Upstreams[0].ResolvedWeight(); got != 1 {
		t.Errorf("omitted upstream weight = %d, want 1", got)
	}
	if got := cfg.Routes[0].EffectiveMaxBodyBytes(); got != 2048 {
		t.Errorf("max body = %d, want 2048", got)
	}
	if got := cfg.Routes[1].EffectiveMaxBodyBytes(); got != config.DefaultMaxBodyBytes {
		t.Errorf("max body = %d, want default %d", got, config.DefaultMaxBodyBytes)
	}
	if cfg.RuleCount() != 1 {
		t.Errorf("RuleCount() = %d, want 1", cfg.RuleCount())
	}
}

func TestLoadDefaultPolicyFile(t *testing.T) {
	cfg, err := config.Load("../../policies/default.yaml")
	if err != nil {
		t.Fatalf("policies/default.yaml failed validation: %v", err)
	}
	if len(cfg.Routes) != 2 {
		t.Errorf("expected 2 routes in default.yaml, got %d", len(cfg.Routes))
	}
	if cfg.RuleCount() == 0 {
		t.Error("expected at least one rule in default.yaml")
	}
}
