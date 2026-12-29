package test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/prize22/micro-waf/internal/config"
	"github.com/prize22/micro-waf/internal/normalize"
	"github.com/prize22/micro-waf/internal/rules"
)

type corpusCase struct {
	Name          string            `json:"name"`
	Method        string            `json:"method"`
	Path          string            `json:"path"`
	Query         string            `json:"query"`
	Body          string            `json:"body"`
	Headers       map[string]string `json:"headers"`
	ClientIP      string            `json:"client_ip"`
	ExpectBlocked bool              `json:"expect_blocked"`
	ExpectRule    string            `json:"expect_rule"`
}

func loadCorpus(t *testing.T, name string) []corpusCase {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read corpus %s: %v", name, err)
	}
	var cases []corpusCase
	if err := json.Unmarshal(b, &cases); err != nil {
		t.Fatalf("parse corpus %s: %v", name, err)
	}
	return cases
}

func loadPolicy(t *testing.T) *config.Config {
	t.Helper()
	cfg, err := config.Load(filepath.Join("testdata", "stage2_policy.yaml"))
	if err != nil {
		t.Fatalf("load policy: %v", err)
	}
	return cfg
}

func toRequest(c corpusCase) rules.Request {
	h := map[string][]string{}
	for k, v := range c.Headers {
		h[k] = []string{v}
	}
	req := rules.Request{
		Method:   c.Method,
		Host:     "app.example.com",
		Path:     c.Path,
		RawQuery: c.Query,
		Headers:  h,
		BodyText: c.Body,
		ClientIP: c.ClientIP,
	}
	// If it looks like JSON, also provide BodyJSON for extraction.
	if len(c.Body) > 0 && (c.Body[0] == '{' || c.Body[0] == '[') {
		req.BodyJSON = []byte(c.Body)
	}
	return req
}

func TestBenignCorpus(t *testing.T) {
	cfg := loadPolicy(t)
	eng := rules.NewEngine(normalize.DefaultLimits())
	for _, c := range loadCorpus(t, "benign.json") {
		t.Run(c.Name, func(t *testing.T) {
			res, norm := eng.Evaluate(cfg.Policies, toRequest(c))
			blocked := false
			var ruleIDs []string
			for _, r := range res {
				ruleIDs = append(ruleIDs, r.RuleID)
				if r.Action == rules.ActionBlock || r.Action == rules.ActionChallenge {
					blocked = true
				}
			}
			if blocked != c.ExpectBlocked {
				t.Fatalf("blocked=%v want %v rules=%v norm.path=%q flags=%v", blocked, c.ExpectBlocked, ruleIDs, norm.Path.Normalized, norm.Normalization)
			}
		})
	}
}

func TestMaliciousCorpus(t *testing.T) {
	cfg := loadPolicy(t)
	eng := rules.NewEngine(normalize.DefaultLimits())
	for _, c := range loadCorpus(t, "malicious.json") {
		t.Run(c.Name, func(t *testing.T) {
			res, norm := eng.Evaluate(cfg.Policies, toRequest(c))
			blocked := false
			matched := map[string]bool{}
			for _, r := range res {
				matched[r.RuleID] = true
				if r.Action == rules.ActionBlock || r.Action == rules.ActionChallenge {
					blocked = true
				}
			}
			if blocked != c.ExpectBlocked {
				t.Fatalf("blocked=%v want %v matched=%v norm.path=%q flags=%v", blocked, c.ExpectBlocked, keys(matched), norm.Path.Normalized, norm.Normalization)
			}
			if c.ExpectRule != "" && !matched[c.ExpectRule] {
				t.Fatalf("expected rule %q to match, got %v (norm.path=%q flags=%v)", c.ExpectRule, keys(matched), norm.Path.Normalized, norm.Normalization)
			}
		})
	}
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
