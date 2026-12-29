// Package router implements deterministic multi-host route matching.
//
// Matching model (Stage 1):
//
//   - Host normalization: case-fold, trim whitespace, strip the port, and
//     strip the FQDN root dot. Bracketed IPv6 literals keep their brackets;
//     any port after "]" is ignored.
//   - Wildcard hosts: "*.example.com" matches any request host ending in
//     ".example.com" (subdomains at any depth). The apex "example.com"
//     itself does NOT match a "*.example.com" route.
//   - Path prefixes are boundary-aware: "/api" matches "/api", "/api/", and
//     "/api/users", but not "/apifoo".
//   - Precedence is a strict total order, so matching is deterministic:
//     exact host beats wildcard; a longer wildcard suffix beats a shorter
//     one; a longer path prefix beats a shorter one. The routing table is
//     sorted once at build time and the first matching entry wins.
//
// Iterative anti-evasion normalization of the request path (percent
// decoding, traversal collapsing) is Stage 2 work; Stage 1 matches the
// path as presented by the caller.
package router

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/prize22/micro-waf/internal/config"
)

// Router is an immutable, validated routing table.
type Router struct {
	entries []entry
}

type entry struct {
	host   string // normalized configured host (exact, or "*.suffix")
	suffix string // wildcard suffix ".example.com"; empty for exact hosts
	prefix string // normalized path prefix ("/" = catch-all)

	hostScore int // 2 = exact host, 1 = wildcard
	suffixLen int // length of suffix (0 for exact hosts)
	prefixLen int // length of prefix

	route *config.Route
}

// New builds the routing table from validated routes. Routes are expected
// to have passed config.Validate; New re-checks the structural invariants
// it depends on and returns an error rather than panicking.
func New(routes []config.Route) (*Router, error) {
	r := &Router{}
	seen := map[string]bool{}

	for i := range routes {
		rt := &routes[i]

		host := strings.ToLower(strings.TrimSpace(rt.Host))
		if host == "" {
			return nil, fmt.Errorf("router: routes[%d]: empty host", i)
		}
		prefix := normalizePrefix(rt.PathPrefix)
		if prefix == "" {
			return nil, fmt.Errorf("router: routes[%d]: empty path prefix", i)
		}

		e := entry{host: host, prefix: prefix}
		if strings.HasPrefix(host, "*.") {
			e.suffix = host[1:] // ".example.com"
			e.hostScore = 1
			e.suffixLen = len(e.suffix)
		} else {
			e.hostScore = 2
		}
		e.prefixLen = len(prefix)

		key := host + " " + prefix
		if seen[key] {
			return nil, fmt.Errorf("router: duplicate route %q %q", host, prefix)
		}
		seen[key] = true

		e.route = rt
		r.entries = append(r.entries, e)
	}

	sort.SliceStable(r.entries, func(a, b int) bool {
		ea, eb := &r.entries[a], &r.entries[b]
		if ea.hostScore != eb.hostScore {
			return ea.hostScore > eb.hostScore
		}
		if ea.suffixLen != eb.suffixLen {
			return ea.suffixLen > eb.suffixLen
		}
		if ea.prefixLen != eb.prefixLen {
			return ea.prefixLen > eb.prefixLen
		}
		return false
	})

	return r, nil
}

// Match returns the most specific route for a request, or false when no
// route matches. hostHeader is the raw Host header value (or SNI name);
// path must not include the query string.
func (r *Router) Match(hostHeader, path string) (*config.Route, bool) {
	h := normalizeHost(hostHeader)
	p := normalizeRequestPath(path)

	for i := range r.entries {
		e := &r.entries[i]
		if !e.matchesHost(h) || !e.matchesPrefix(p) {
			continue
		}
		return e.route, true
	}
	return nil, false
}

func (e *entry) matchesHost(h string) bool {
	if e.suffix == "" {
		return h == e.host
	}
	// Wildcard: the request host must end with the suffix at a label
	// boundary and must not be the suffix itself (the apex).
	return h != e.suffix && strings.HasSuffix(h, e.suffix)
}

func (e *entry) matchesPrefix(p string) bool {
	if e.prefix == "/" {
		return true
	}
	if !strings.HasPrefix(p, e.prefix) {
		return false
	}
	if len(p) == len(e.prefix) {
		return true
	}
	return p[len(e.prefix)] == '/'
}

// normalizeHost folds case, strips the port, and strips the FQDN root dot.
func normalizeHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	h = strings.TrimSuffix(h, ".")

	if strings.HasPrefix(h, "[") {
		if end := strings.Index(h, "]"); end != -1 {
			return h[:end+1] // [::1] — any port after "]" is irrelevant
		}
	}
	if i := strings.LastIndex(h, ":"); i != -1 {
		if port, err := strconv.Atoi(h[i+1:]); err == nil && port >= 0 && port <= 65535 {
			return h[:i]
		}
	}
	return h
}

// normalizeRequestPath is Stage 1's minimal path handling: guarantee a
// leading slash. Stage 2 replaces this with the iterative anti-evasion
// normalizer before matching.
func normalizeRequestPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		return "/" + p
	}
	return p
}

func normalizePrefix(p string) string {
	if p != "/" {
		p = strings.TrimRight(p, "/")
	}
	if p == "" {
		p = "/"
	}
	return p
}
