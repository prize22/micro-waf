package rules_test

import (
	"strings"
	"testing"

	"github.com/prize22/micro-waf/internal/rules"
)

func validRule(id string) rules.Rule {
	return rules.Rule{
		ID:      id,
		Target:  rules.TargetQuery,
		Pattern: `(?i)\bunion\b\s+select`,
		Action:  rules.ActionBlock,
	}
}

func TestRuleValidateOK(t *testing.T) {
	r := validRule("ok-rule")
	r.Exceptions = rules.Exceptions{Patterns: []string{`^/health`}}
	if issues := r.Validate(); len(issues) != 0 {
		t.Fatalf("expected no issues, got %v", issues)
	}
	if r.MatchRE() == nil {
		t.Fatal("expected compiled pattern after successful validation")
	}
	if len(r.ExceptionREs()) != 1 {
		t.Fatalf("expected 1 compiled exception, got %d", len(r.ExceptionREs()))
	}
}

func TestRuleBadTarget(t *testing.T) {
	r := validRule("bad-target")
	r.Target = "headers"
	issues := r.Validate()
	if len(issues) == 0 || !strings.Contains(issues[0], "target") {
		t.Fatalf("expected target issue, got %v", issues)
	}
}

func TestRuleBadAction(t *testing.T) {
	r := validRule("bad-action")
	r.Action = "deny"
	issues := r.Validate()
	if len(issues) == 0 || !strings.Contains(issues[0], "action") {
		t.Fatalf("expected action issue, got %v", issues)
	}
}

func TestRuleBadRegex(t *testing.T) {
	r := validRule("bad-regex")
	r.Pattern = `(?i)\bunion(`
	joined := strings.Join(r.Validate(), "\n")
	if !strings.Contains(joined, "RE2") {
		t.Fatalf("expected RE2 compile issue, got %v", joined)
	}
}

func TestRulePatternTooLong(t *testing.T) {
	r := validRule("too-long")
	r.Pattern = strings.Repeat("a", rules.MaxPatternLen+1)
	joined := strings.Join(r.Validate(), "\n")
	if !strings.Contains(joined, "max") {
		t.Fatalf("expected length issue, got %v", joined)
	}
}

func TestRuleEmptyPattern(t *testing.T) {
	r := validRule("empty-pattern")
	r.Pattern = ""
	joined := strings.Join(r.Validate(), "\n")
	if !strings.Contains(joined, "pattern") && !strings.Contains(joined, "must define") {
		t.Fatalf("expected required issue, got %v", joined)
	}
}

func TestRuleBadException(t *testing.T) {
	r := validRule("bad-exception")
	r.Exceptions = rules.Exceptions{Patterns: []string{`(`}}
	joined := strings.Join(r.Validate(), "\n")
	if !strings.Contains(joined, "RE2") {
		t.Fatalf("expected exception compile issue, got %v", joined)
	}
}

func TestStatusCodeDiscipline(t *testing.T) {
	// block with explicit in-range code: OK
	r := validRule("blk-ok")
	r.StatusCode = 404
	if issues := r.Validate(); len(issues) != 0 {
		t.Fatalf("unexpected issues: %v", issues)
	}

	// block out of range
	r = validRule("blk-range")
	r.StatusCode = 700
	if joined := strings.Join(r.Validate(), "\n"); !strings.Contains(joined, "out of range") {
		t.Fatalf("expected range issue, got %v", joined)
	}

	// log with status code
	r = validRule("log-code")
	r.Action = rules.ActionLog
	r.StatusCode = 403
	if joined := strings.Join(r.Validate(), "\n"); !strings.Contains(joined, "status_code must not be set") {
		t.Fatalf("expected status_code issue for log, got %v", joined)
	}

	// allow with status code
	r = validRule("allow-code")
	r.Action = rules.ActionAllow
	r.StatusCode = 200
	if joined := strings.Join(r.Validate(), "\n"); !strings.Contains(joined, "status_code must not be set") {
		t.Fatalf("expected status_code issue for allow, got %v", joined)
	}

	// challenge without status code: OK (default applies)
	r = validRule("challenge-default")
	r.Action = rules.ActionChallenge
	if issues := r.Validate(); len(issues) != 0 {
		t.Fatalf("unexpected issues: %v", issues)
	}
}

func TestValidateAll(t *testing.T) {
	policies := []rules.Policy{
		{Name: "p-one", Rules: []rules.Rule{validRule("r1"), validRule("r2")}},
		{Name: "p-two", Rules: []rules.Rule{validRule("r3")}},
	}
	if issues := rules.ValidateAll(policies); len(issues) != 0 {
		t.Fatalf("expected valid policy set, got %v", issues)
	}
	if policies[0].Rules[0].MatchRE() == nil {
		t.Fatal("expected compiled patterns after ValidateAll")
	}
}

func TestValidateAllDuplicateRuleID(t *testing.T) {
	policies := []rules.Policy{
		{Name: "p1", Rules: []rules.Rule{validRule("same-id")}},
		{Name: "p2", Rules: []rules.Rule{validRule("same-id")}},
	}
	joined := strings.Join(rules.ValidateAll(policies), "\n")
	if !strings.Contains(joined, "duplicate rule id") {
		t.Fatalf("expected duplicate rule id issue, got %v", joined)
	}
}

func TestValidateAllDuplicatePolicyName(t *testing.T) {
	policies := []rules.Policy{
		{Name: "same", Rules: []rules.Rule{validRule("r1")}},
		{Name: "same", Rules: []rules.Rule{validRule("r2")}},
	}
	joined := strings.Join(rules.ValidateAll(policies), "\n")
	if !strings.Contains(joined, "duplicate policy name") {
		t.Fatalf("expected duplicate policy name issue, got %v", joined)
	}
}

func TestValidateAllBadPolicyName(t *testing.T) {
	policies := []rules.Policy{{Name: "Bad Name", Rules: []rules.Rule{validRule("r1")}}}
	joined := strings.Join(rules.ValidateAll(policies), "\n")
	if !strings.Contains(joined, "name must be lowercase") {
		t.Fatalf("expected policy name issue, got %v", joined)
	}
}

func TestValidateAllMissingRuleID(t *testing.T) {
	policies := []rules.Policy{{Name: "p", Rules: []rules.Rule{validRule("")}}}
	joined := strings.Join(rules.ValidateAll(policies), "\n")
	if !strings.Contains(joined, "missing rule id") {
		t.Fatalf("expected missing rule id issue, got %v", joined)
	}
}

func TestValidateAllBadRuleIDFormat(t *testing.T) {
	policies := []rules.Policy{{Name: "p", Rules: []rules.Rule{validRule("BadID!")}}}
	joined := strings.Join(rules.ValidateAll(policies), "\n")
	if !strings.Contains(joined, "rule id") {
		t.Fatalf("expected rule id format issue, got %v", joined)
	}
}
