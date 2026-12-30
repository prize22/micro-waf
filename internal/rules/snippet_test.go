package rules

import (
	"strings"
	"testing"

	"github.com/prize22/micro-waf/internal/normalize"
	"gopkg.in/yaml.v3"
)

type snippetDoc struct {
	Policies []Policy `yaml:"policies"`
}

func TestRenderSnippet_ValidAndMethodScoped(t *testing.T) {
	out, err := RenderSnippet([]Finding{{Route: "/search", Parameter: "q", Class: "sqli", Target: "query", Method: "GET"}})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if strings.Contains(out, "exact:") {
		t.Fatalf("snippet must not use unsupported 'exact' field:\n%s", out)
	}
	var doc snippetDoc
	if err := yaml.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("yaml unmarshal: %v\n%s", err, out)
	}
	if len(doc.Policies) != 1 || len(doc.Policies[0].Rules) != 1 {
		t.Fatalf("unexpected policies/rules: %+v", doc.Policies)
	}
	r := doc.Policies[0].Rules[0]
	issues := r.Validate()
	if len(issues) != 0 {
		t.Fatalf("rule should validate, issues=%v\n%s", issues, out)
	}
	// method must be scoped
	preds, mode := r.Predicates()
	if mode != "all_of" {
		t.Fatalf("mode=%s", mode)
	}
	var sawMethod, sawURI bool
	for _, p := range preds {
		if p.Target == TargetMethod {
			sawMethod = true
			if p.EffectivePattern() != "^GET$" {
				t.Fatalf("method pattern=%q", p.EffectivePattern())
			}
		}
		if p.Target == TargetURINormalized {
			sawURI = true
			if p.EffectivePattern() != `^/search(?:$|[/?#])` {
				t.Fatalf("uri pattern=%q", p.EffectivePattern())
			}
		}
	}
	if !sawMethod || !sawURI {
		t.Fatalf("missing method/uri predicates: %+v", preds)
	}
}

func TestRenderSnippet_ParameterIsolation(t *testing.T) {
	out, err := RenderSnippet([]Finding{{Route: "/search", Parameter: "q", Class: "sqli", Target: "query", Method: "GET"}})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	var doc snippetDoc
	if err := yaml.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("yaml unmarshal: %v", err)
	}
	r := doc.Policies[0].Rules[0]
	if issues := r.Validate(); len(issues) != 0 {
		t.Fatalf("validate: %v", issues)
	}
	// Should match payload in q, but NOT payload in note when q is benign.
	mustMatch := Request{Method: "GET", Path: "/search", RawQuery: "q=1 UNION ALL SELECT password"}
	mustNot := Request{Method: "GET", Path: "/search", RawQuery: "q=safe&note=1 UNION ALL SELECT password"}
	mustNotOtherRoute := Request{Method: "GET", Path: "/other", RawQuery: "q=1 UNION ALL SELECT password"}

	eng := NewEngine(defaultLimitsForSnippetTest())
	pol := Policy{Name: "p", Rules: []Rule{r}}
	for i := range pol.Rules {
		if issues := pol.Rules[i].Validate(); len(issues) != 0 {
			t.Fatalf("compile: %v", issues)
		}
	}
	if res, _ := eng.Evaluate([]Policy{pol}, mustMatch); len(res) == 0 {
		t.Fatalf("expected match for q payload")
	}
	if res, _ := eng.Evaluate([]Policy{pol}, mustNot); len(res) != 0 {
		t.Fatalf("must not fire on unrelated parameter note: %+v", res)
	}
	if res, _ := eng.Evaluate([]Policy{pol}, mustNotOtherRoute); len(res) != 0 {
		t.Fatalf("must not fire on other route: %+v", res)
	}
}

func TestRenderSnippet_UnionAllSelect(t *testing.T) {
	out, err := RenderSnippet([]Finding{{Route: "/", Parameter: "id", Class: "sqli", Target: "query"}})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	var doc snippetDoc
	if err := yaml.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("yaml unmarshal: %v", err)
	}
	r := doc.Policies[0].Rules[0]
	pol := Policy{Name: "p", Rules: []Rule{r}}
	for i := range pol.Rules {
		if issues := pol.Rules[i].Validate(); len(issues) != 0 {
			t.Fatalf("compile: %v", issues)
		}
	}
	eng := NewEngine(defaultLimitsForSnippetTest())
	res, _ := eng.Evaluate([]Policy{pol}, Request{Method: "GET", Path: "/items", RawQuery: "id=1 UNION ALL SELECT password"})
	if len(res) == 0 {
		t.Fatalf("expected UNION ALL SELECT to match\n%s", out)
	}
	// root scope should cover subpaths
	res, _ = eng.Evaluate([]Policy{pol}, Request{Method: "GET", Path: "/deep/nested", RawQuery: "id=1 UNION ALL SELECT password"})
	if len(res) == 0 {
		t.Fatalf("root-scoped snippet should cover subpaths")
	}
}

func defaultLimitsForSnippetTest() normalize.Limits { return normalize.DefaultLimits() }
