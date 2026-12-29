package rules

import (
	"strings"
	"testing"

	"github.com/prize22/micro-waf/internal/normalize"
)

func TestEngineBasicRegex(t *testing.T) {
	policies := []Policy{{
		Name: "p",
		Rules: []Rule{{
			ID: "r1", Target: TargetQuery, Pattern: `(?i)union\s+select`,
			Action: ActionBlock,
		}},
	}}
	for i := range policies {
		for j := range policies[i].Rules {
			if issues := policies[i].Rules[j].Validate(); len(issues) > 0 {
				t.Fatalf("validate: %v", issues)
			}
		}
	}
	eng := NewEngine(normalize.DefaultLimits())
	mr, _ := eng.EvaluateFirst(policies, Request{Method: "GET", Path: "/api", RawQuery: "id=1%20UNION%20SELECT%20password"})
	if mr == nil || mr.RuleID != "r1" {
		t.Fatalf("expected r1, got %+v", mr)
	}
	if mr.StatusCode != DefaultBlockStatusCode {
		t.Fatalf("status=%d", mr.StatusCode)
	}
	if mr.Evidence.Value == "" {
		t.Fatalf("expected evidence")
	}
}

func TestEngineAllOf(t *testing.T) {
	r := Rule{
		ID: "allof", Action: ActionBlock,
		AllOf: []Predicate{
			{Target: TargetMethod, Regex: `^POST$`},
			{Target: TargetBodyText, ContainsAny: []string{"drop table"}},
		},
	}
	if issues := r.Validate(); len(issues) > 0 {
		t.Fatalf("validate: %v", issues)
	}
	eng := NewEngine(normalize.DefaultLimits())
	p := []Policy{{Name: "p", Rules: []Rule{r}}}

	// both match
	mr, _ := eng.EvaluateFirst(p, Request{Method: "POST", Path: "/", BodyText: "please DROP TABLE users"})
	if mr == nil {
		t.Fatal("expected match")
	}
	// only one matches
	mr, _ = eng.EvaluateFirst(p, Request{Method: "GET", Path: "/", BodyText: "drop table"})
	if mr != nil {
		t.Fatalf("should not match: %+v", mr)
	}
}

func TestEngineAnyOf(t *testing.T) {
	r := Rule{
		ID: "anyof", Action: ActionBlock,
		AnyOf: []Predicate{
			{Target: TargetQuery, ContainsAny: []string{"<script"}},
			{Target: TargetBodyJSONValues, Regex: `(?i)<script`},
		},
	}
	if issues := r.Validate(); len(issues) > 0 {
		t.Fatalf("validate: %v", issues)
	}
	eng := NewEngine(normalize.DefaultLimits())
	p := []Policy{{Name: "p", Rules: []Rule{r}}}

	mr, _ := eng.EvaluateFirst(p, Request{Method: "POST", Path: "/", BodyText: `{"x":"<script>alert(1)</script>"}`, BodyJSON: []byte(`{"x":"<script>alert(1)</script>"}`)})
	if mr == nil {
		t.Fatal("expected match")
	}
}

func TestEngineCIDRIPv4Mapped(t *testing.T) {
	r := Rule{
		ID: "cidr", Action: ActionBlock, Severity: SeverityHigh,
		Match: &Predicate{Target: TargetClientIP, CIDR: []string{"169.254.169.254/32", "127.0.0.0/8"}},
	}
	if issues := r.Validate(); len(issues) > 0 {
		t.Fatalf("validate: %v", issues)
	}
	eng := NewEngine(normalize.DefaultLimits())
	p := []Policy{{Name: "p", Rules: []Rule{r}}}

	cases := []struct {
		ip   string
		want bool
	}{
		{"169.254.169.254", true},
		{"::ffff:169.254.169.254", true},
		{"127.0.0.1", true},
		{"::ffff:127.0.0.1", true},
		{"8.8.8.8", false},
	}
	for _, c := range cases {
		mr, _ := eng.EvaluateFirst(p, Request{Method: "GET", Path: "/", ClientIP: c.ip})
		got := mr != nil
		if got != c.want {
			t.Fatalf("ip=%s got=%v want=%v", c.ip, got, c.want)
		}
	}
}

func TestEngineHeaderTarget(t *testing.T) {
	r := Rule{
		ID: "ua", Action: ActionBlock,
		Match: &Predicate{Target: TargetHeader, Header: "User-Agent", ContainsAny: []string{"sqlmap", "nikto"}},
	}
	if issues := r.Validate(); len(issues) > 0 {
		t.Fatalf("validate: %v", issues)
	}
	eng := NewEngine(normalize.DefaultLimits())
	p := []Policy{{Name: "p", Rules: []Rule{r}}}

	mr, _ := eng.EvaluateFirst(p, Request{Method: "GET", Path: "/", Headers: map[string][]string{"User-Agent": {"sqlmap/1.0"}}})
	if mr == nil {
		t.Fatal("expected match")
	}
	mr, _ = eng.EvaluateFirst(p, Request{Method: "GET", Path: "/", Headers: map[string][]string{"User-Agent": {"Mozilla/5.0"}}})
	if mr != nil {
		t.Fatalf("unexpected: %+v", mr)
	}
}

func TestEngineExceptionsPathAndHeader(t *testing.T) {
	r := Rule{
		ID: "block-admin", Action: ActionBlock,
		Target: TargetURINormalized, Pattern: `^/admin`,
		Exceptions: Exceptions{
			Paths:           []string{"/admin/health"},
			RequiredHeaders: []HeaderMatch{{Name: "X-Internal", Value: "letmein"}},
		},
	}
	// note: RequiredHeaders as structured exception means "if ALL listed headers match, skip rule".
	// Also path exception is independent (either skips). That matches our implementation.
	// But our implementation skips if paths match OR if all required headers match.
	if issues := r.Validate(); len(issues) > 0 {
		t.Fatalf("validate: %v", issues)
	}
	eng := NewEngine(normalize.DefaultLimits())
	p := []Policy{{Name: "p", Rules: []Rule{r}}}

	// blocked
	mr, _ := eng.EvaluateFirst(p, Request{Method: "GET", Path: "/admin/users"})
	if mr == nil {
		t.Fatal("expected block")
	}
	// path exception
	mr, _ = eng.EvaluateFirst(p, Request{Method: "GET", Path: "/admin/health"})
	if mr != nil {
		t.Fatalf("path exception should skip: %+v", mr)
	}
	// header exception
	mr, _ = eng.EvaluateFirst(p, Request{Method: "GET", Path: "/admin/users", Headers: map[string][]string{"X-Internal": {"letmein"}}})
	if mr != nil {
		t.Fatalf("header exception should skip: %+v", mr)
	}
	// wrong header value
	mr, _ = eng.EvaluateFirst(p, Request{Method: "GET", Path: "/admin/users", Headers: map[string][]string{"X-Internal": {"nope"}}})
	if mr == nil {
		t.Fatal("wrong header should not be excepted")
	}
}

func TestEngineEvidenceTruncation(t *testing.T) {
	long := strings.Repeat("A", 500) + "UNION SELECT" + strings.Repeat("B", 500)
	r := Rule{ID: "long", Target: TargetQuery, Pattern: `UNION SELECT`, Action: ActionBlock}
	if issues := r.Validate(); len(issues) > 0 {
		t.Fatalf("validate: %v", issues)
	}
	eng := NewEngine(normalize.DefaultLimits())
	p := []Policy{{Name: "p", Rules: []Rule{r}}}
	mr, _ := eng.EvaluateFirst(p, Request{Method: "GET", Path: "/", RawQuery: "q=" + long})
	if mr == nil {
		t.Fatal("expected match")
	}
	if len(mr.Evidence.Value) > normalize.MaxEvidenceLen+10 { // allow small rune/ellipsis slack
		t.Fatalf("evidence too long: %d", len(mr.Evidence.Value))
	}
}

func TestEngineNormalizedPathBypass(t *testing.T) {
	r := Rule{ID: "trav", Target: TargetURINormalized, Pattern: `(?i)(?:^|/)\.\.(?:/|$)|etc/passwd`, Action: ActionBlock}
	if issues := r.Validate(); len(issues) > 0 {
		t.Fatalf("validate: %v", issues)
	}
	eng := NewEngine(normalize.DefaultLimits())
	p := []Policy{{Name: "p", Rules: []Rule{r}}}
	// double-encoded traversal should be normalized and flagged; the normalized path collapses traversal
	// but the raw/decoded evidence still contains .. patterns in some forms. Our normalizer resolves ..
	// so normalized becomes /etc/passwd. The pattern should match etc/passwd.
	mr, norm := eng.EvaluateFirst(p, Request{Method: "GET", Path: "/%252e%252e/%252e%252e/etc/passwd"})
	if mr == nil {
		t.Fatalf("expected match, norm=%q flags=%v", norm.Path.Normalized, norm.Path.Flags.Labels())
	}
	if norm.Path.Normalized != "/etc/passwd" {
		t.Fatalf("normalized=%q", norm.Path.Normalized)
	}
}
