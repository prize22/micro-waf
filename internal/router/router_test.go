package router_test

import (
	"testing"

	"github.com/prize22/micro-waf/internal/config"
	"github.com/prize22/micro-waf/internal/router"
)

func route(host, prefix string) config.Route {
	return config.Route{
		Host:       host,
		PathPrefix: prefix,
		Upstreams:  []config.Upstream{{URL: "http://127.0.0.1:9"}},
	}
}

func build(t *testing.T, routes ...config.Route) *router.Router {
	t.Helper()
	r, err := router.New(routes)
	if err != nil {
		t.Fatalf("router.New: %v", err)
	}
	return r
}

func TestMatchExactHostNormalization(t *testing.T) {
	rt := build(t, route("app.example.com", "/"))
	cases := []struct {
		in   string
		want bool
	}{
		{"app.example.com", true},
		{"APP.EXAMPLE.COM", true},
		{"  app.example.com  ", true},
		{"app.example.com:443", true},
		{"app.example.com.", true},
		{"app.example.org", false},
		{"other.example.com", false},
		{"", false},
	}
	for _, tc := range cases {
		_, ok := rt.Match(tc.in, "/")
		if ok != tc.want {
			t.Errorf("Match(%q, \"/\") ok = %v, want %v", tc.in, ok, tc.want)
		}
	}
}

func TestMatchWildcard(t *testing.T) {
	rt := build(t, route("*.example.com", "/"))
	positive := []string{"api.example.com", "a.b.example.com", "API.Example.Com"}
	negative := []string{"example.com", "notexample.com", "example.com.evil.net", "api.example.org", ""}
	for _, h := range positive {
		if _, ok := rt.Match(h, "/"); !ok {
			t.Errorf("wildcard should match %q", h)
		}
	}
	for _, h := range negative {
		if _, ok := rt.Match(h, "/"); ok {
			t.Errorf("wildcard should not match %q", h)
		}
	}
}

func TestMatchLongestPrefixWins(t *testing.T) {
	rt := build(t,
		route("app.example.com", "/"),
		route("app.example.com", "/api"),
		route("app.example.com", "/api/v2"),
	)
	cases := []struct {
		path string
		want string
	}{
		{"/", "/"},
		{"/web", "/"},
		{"/api", "/api"},
		{"/api/", "/api"},
		{"/api/users", "/api"},
		{"/api/v2", "/api/v2"},
		{"/api/v2/items", "/api/v2"},
	}
	for _, tc := range cases {
		got, ok := rt.Match("app.example.com", tc.path)
		if !ok {
			t.Fatalf("Match(%q) found no route", tc.path)
		}
		if got.PathPrefix != tc.want {
			t.Errorf("Match(%q) prefix = %q, want %q", tc.path, got.PathPrefix, tc.want)
		}
	}
}

func TestMatchPrefixBoundary(t *testing.T) {
	rt := build(t, route("app.example.com", "/api"))
	for _, p := range []string{"/apifoo", "/api2", "/api-internal", "/apix/y"} {
		if _, ok := rt.Match("app.example.com", p); ok {
			t.Errorf("prefix /api must not match %q", p)
		}
	}
}

func TestExactHostBeatsWildcard(t *testing.T) {
	rt := build(t,
		route("*.example.com", "/"),
		route("api.example.com", "/"),
	)
	got, ok := rt.Match("api.example.com", "/x")
	if !ok || got.Host != "api.example.com" {
		t.Fatalf("exact host should win; got %v (ok=%v)", got, ok)
	}
	got, ok = rt.Match("www.example.com", "/x")
	if !ok || got.Host != "*.example.com" {
		t.Fatalf("wildcard should serve other subdomains; got %v (ok=%v)", got, ok)
	}
}

func TestMoreSpecificWildcardWins(t *testing.T) {
	rt := build(t,
		route("*.example.com", "/"),
		route("*.api.example.com", "/"),
	)
	got, ok := rt.Match("v1.api.example.com", "/x")
	if !ok || got.Host != "*.api.example.com" {
		t.Fatalf("more specific wildcard should win; got %v (ok=%v)", got, ok)
	}
	got, ok = rt.Match("v1.other.example.com", "/x")
	if !ok || got.Host != "*.example.com" {
		t.Fatalf("broader wildcard should serve; got %v (ok=%v)", got, ok)
	}
}

func TestPrefixTrailingSlashNormalized(t *testing.T) {
	rt := build(t, route("app.example.com", "/api/"))
	if _, ok := rt.Match("app.example.com", "/api/users"); !ok {
		t.Error("trailing slash in configured prefix should normalize away")
	}
}

func TestNoMatch(t *testing.T) {
	rt := build(t, route("app.example.com", "/api"))
	if _, ok := rt.Match("other.example.com", "/api"); ok {
		t.Error("different host should not match")
	}
	if _, ok := rt.Match("app.example.com", "/web"); ok {
		t.Error("non-matching prefix should not match")
	}
}

func TestNewRejectsDuplicateRoutes(t *testing.T) {
	_, err := router.New([]config.Route{
		route("app.example.com", "/"),
		route("app.example.com", "/"),
	})
	if err == nil {
		t.Fatal("expected duplicate route error from router.New")
	}
}

func TestOrderIndependentMatching(t *testing.T) {
	routes := []config.Route{
		route("*.example.com", "/"),
		route("app.example.com", "/api"),
		route("app.example.com", "/"),
	}
	r1, err := router.New(routes)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := router.New([]config.Route{routes[2], routes[0], routes[1]})
	if err != nil {
		t.Fatal(err)
	}
	queries := [][2]string{
		{"app.example.com", "/api/x"},
		{"app.example.com", "/"},
		{"www.example.com", "/anything"},
		{"unknown.example.net", "/"},
	}
	for _, q := range queries {
		g1, ok1 := r1.Match(q[0], q[1])
		g2, ok2 := r2.Match(q[0], q[1])
		if ok1 != ok2 {
			t.Errorf("Match(%q,%q) ok mismatch: %v vs %v", q[0], q[1], ok1, ok2)
			continue
		}
		if ok1 && g1.PathPrefix != g2.PathPrefix {
			t.Errorf("Match(%q,%q) prefix mismatch: %q vs %q", q[0], q[1], g1.PathPrefix, g2.PathPrefix)
		}
	}
}
