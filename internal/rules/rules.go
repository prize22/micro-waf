// Package rules defines the declarative WAF detection-rule model.
//
// Every rule is validated and compiled at configuration load time:
// patterns are compiled as RE2 regular expressions (linear-time matching,
// so neither a hostile nor an accidental pattern can cause catastrophic
// backtracking), targets and actions are checked against closed
// vocabularies, and status codes are range-checked per action. A rule that
// fails any of these checks prevents the whole configuration from becoming
// active — the foundation for Stage 3's safe hot-reload.
package rules

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

const (
	// MaxPatternLen bounds the length of rule patterns and exceptions in
	// bytes. RE2 matching is linear-time, but pathological rules are still
	// rejected at load time so the active ruleset stays auditable.
	MaxPatternLen = 2048

	// DefaultBlockStatusCode is the status returned by block and challenge
	// rules that do not specify a status_code.
	DefaultBlockStatusCode = 403
)

// Action is what a matching rule does with the request.
type Action string

const (
	// ActionAllow stops rule evaluation and permits the request.
	ActionAllow Action = "allow"
	// ActionLog records the match in the audit log and continues
	// evaluation.
	ActionLog Action = "log"
	// ActionChallenge answers with an interstitial challenge (Stage 2+).
	ActionChallenge Action = "challenge"
	// ActionBlock denies the request with status_code.
	ActionBlock Action = "block"
)

// Target is a bounded inspection surface. Stage 1 validates the vocabulary;
// the extraction pipeline that populates these surfaces arrives in Stage 2.
type Target string

const (
	// TargetURINormalized is the iteratively normalized request URI path.
	TargetURINormalized Target = "uri_normalized"
	// TargetQuery is the raw query string.
	TargetQuery Target = "query"
	// TargetBodyText is the decoded request body as text.
	TargetBodyText Target = "body_text"
	// TargetBodyJSONValues is the string values of a JSON request body.
	TargetBodyJSONValues Target = "body_json_values"
)

var (
	validTargets = map[Target]bool{
		TargetURINormalized:  true,
		TargetQuery:          true,
		TargetBodyText:       true,
		TargetBodyJSONValues: true,
	}

	validActions = map[Action]bool{
		ActionAllow:     true,
		ActionLog:       true,
		ActionChallenge: true,
		ActionBlock:     true,
	}

	// policyNameRE constrains policy names to stable, auditable slugs.
	policyNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

	// ruleIDRE constrains rule identifiers. Rule IDs are stable across
	// configuration revisions so log consumers can track them.
	ruleIDRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)
)

// Rule is a single declarative detection rule.
type Rule struct {
	// ID uniquely identifies the rule across the entire configuration.
	ID string `yaml:"id"`
	// Description is human-readable documentation; never used for matching.
	Description string `yaml:"description,omitempty"`
	// Target is the bounded request surface the pattern inspects.
	Target Target `yaml:"target"`
	// Pattern is an RE2 regular expression matched against the target.
	Pattern string `yaml:"pattern"`
	// Action is what happens when the rule matches.
	Action Action `yaml:"action"`
	// StatusCode is the response status for block and challenge actions.
	// It must not be set for allow and log actions. 0 selects the default
	// (DefaultBlockStatusCode).
	StatusCode int `yaml:"status_code,omitempty"`
	// Exceptions are RE2 patterns; if any of them matches the same target,
	// this rule does not fire (documented allowlisting).
	Exceptions []string `yaml:"exceptions,omitempty"`

	// matchRE and exceptionREs are compiled forms produced by Validate.
	// They are never decoded from YAML and are consumed by the Stage 2
	// evaluation engine.
	matchRE      *regexp.Regexp
	exceptionREs []*regexp.Regexp
}

// Policy is a named bundle of rules that routes reference by name.
type Policy struct {
	Name  string `yaml:"name"`
	Rules []Rule `yaml:"rules"`
}

// MatchRE returns the compiled pattern, or nil if the rule failed
// validation.
func (r *Rule) MatchRE() *regexp.Regexp { return r.matchRE }

// ExceptionREs returns the compiled exception patterns.
func (r *Rule) ExceptionREs() []*regexp.Regexp { return r.exceptionREs }

// Validate checks one rule: enum membership, pattern bounds, status-code
// discipline, and RE2 compilation. All problems are returned in a single
// pass; compiled forms are stored on the rule only when its pattern and
// exceptions compile cleanly.
func (r *Rule) Validate() []string {
	var issues []string

	if !validTargets[r.Target] {
		issues = append(issues, fmt.Sprintf("target %q is not valid (want one of %s)",
			r.Target, joinTargets()))
	}
	if !validActions[r.Action] {
		issues = append(issues, fmt.Sprintf("action %q is not valid (want allow, log, challenge, or block)", r.Action))
	}

	if r.Pattern == "" {
		issues = append(issues, "pattern is required")
	} else {
		if len(r.Pattern) > MaxPatternLen {
			issues = append(issues, fmt.Sprintf("pattern is %d bytes (max %d)", len(r.Pattern), MaxPatternLen))
		}
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			issues = append(issues, fmt.Sprintf("pattern does not compile as RE2: %v", err))
		} else {
			r.matchRE = re
		}
	}

	for i, exc := range r.Exceptions {
		if len(exc) > MaxPatternLen {
			issues = append(issues, fmt.Sprintf("exceptions[%d] is %d bytes (max %d)", i, len(exc), MaxPatternLen))
			continue
		}
		re, err := regexp.Compile(exc)
		if err != nil {
			issues = append(issues, fmt.Sprintf("exceptions[%d] does not compile as RE2: %v", i, err))
		} else {
			r.exceptionREs = append(r.exceptionREs, re)
		}
	}

	switch r.Action {
	case ActionBlock, ActionChallenge:
		if r.StatusCode != 0 && (r.StatusCode < 400 || r.StatusCode > 599) {
			issues = append(issues, fmt.Sprintf("status_code %d is out of range (want 400-599 for block/challenge; 0 selects the default %d)",
				r.StatusCode, DefaultBlockStatusCode))
		}
	case ActionAllow, ActionLog:
		if r.StatusCode != 0 {
			issues = append(issues, "status_code must not be set for allow or log actions")
		}
	}

	return issues
}

// ValidateAll validates a complete policy set in one pass: policy names,
// global rule-ID uniqueness, and per-rule compilation. It returns every
// problem found so operators can fix the whole configuration at once.
//
// On success every rule's regexes are compiled and stored for the
// evaluation engine.
func ValidateAll(policies []Policy) []string {
	var issues []string

	type loc struct{ policy, rule int }
	seenPolicy := map[string]int{}
	seenRuleID := map[string]loc{}

	for i := range policies {
		p := &policies[i]

		if p.Name == "" {
			issues = append(issues, fmt.Sprintf("policies[%d]: missing name", i))
		} else if !policyNameRE.MatchString(p.Name) {
			issues = append(issues, fmt.Sprintf("policies[%d] (%s): name must be lowercase letters, digits, or hyphens, starting alnum (max 64 chars)", i, p.Name))
		}
		if j, ok := seenPolicy[p.Name]; ok {
			issues = append(issues, fmt.Sprintf("policies[%d] (%s): duplicate policy name (already defined at policies[%d])", i, p.Name, j))
		}
		seenPolicy[p.Name] = i

		for j := range p.Rules {
			r := &p.Rules[j]
			where := fmt.Sprintf("policies[%d] (%s) rules[%d]", i, p.Name, j)

			if r.ID == "" {
				issues = append(issues, where+": missing rule id")
				continue
			}
			if !ruleIDRE.MatchString(r.ID) {
				issues = append(issues, fmt.Sprintf("%s: rule id %q must be lowercase letters, digits, dot, underscore, or hyphen, starting alnum (max 128 chars)", where, r.ID))
			}
			if k, ok := seenRuleID[r.ID]; ok {
				issues = append(issues, fmt.Sprintf("%s: duplicate rule id %q (first defined in policies[%d] rules[%d])", where, r.ID, k.policy, k.rule))
			}
			seenRuleID[r.ID] = loc{policy: i, rule: j}

			for _, iss := range r.Validate() {
				issues = append(issues, where+": "+iss)
			}
		}
	}

	return issues
}

func joinTargets() string {
	names := make([]string, 0, len(validTargets))
	for t := range validTargets {
		names = append(names, string(t))
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}
