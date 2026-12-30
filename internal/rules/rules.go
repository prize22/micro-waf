// Package rules defines the declarative WAF detection-rule model and the
// evaluation engine.
//
// Every rule is validated and compiled at configuration load time:
// patterns are compiled as RE2 regular expressions (linear-time matching,
// so neither a hostile nor an accidental pattern can cause catastrophic
// backtracking), targets/actions are checked against closed vocabularies,
// CIDRs are parsed, and status codes are range-checked per action. A rule
// that fails any check prevents the whole configuration from becoming
// active — the foundation for Stage 3's safe hot-reload.
package rules

import (
	"fmt"
	"net"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	// MaxPatternLen bounds the length of regex patterns and exception
	// patterns in bytes. RE2 matching is linear-time, but pathological
	// rules are still rejected at load time so the active ruleset stays
	// auditable.
	MaxPatternLen = 2048

	// MaxContainsLen bounds a contains_any token.
	MaxContainsLen = 512

	// DefaultBlockStatusCode is the status returned by block and challenge
	// rules that do not specify a status_code.
	DefaultBlockStatusCode = 403

	// MaxEvidenceLen bounds evidence snippets in match results.
	MaxEvidenceLen = 256
)

// Action is what a matching rule does with the request.
type Action string

const (
	ActionAllow     Action = "allow"
	ActionLog       Action = "log"
	ActionChallenge Action = "challenge"
	ActionBlock     Action = "block"
)

// Severity is an operator-facing label attached to a match result.
type Severity string

const (
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// Target is a bounded inspection surface.
type Target string

const (
	TargetURINormalized  Target = "uri_normalized"
	TargetURIRaw         Target = "uri_raw"
	TargetURIDecoded     Target = "uri_decoded"
	TargetQuery          Target = "query"
	TargetBodyText       Target = "body_text"
	TargetBodyJSONValues Target = "body_json_values"
	TargetHeader         Target = "header"
	TargetMethod         Target = "method"
	TargetHost           Target = "host"
	TargetClientIP       Target = "client_ip"
)

var (
	validTargets = map[Target]bool{
		TargetURINormalized:  true,
		TargetURIRaw:         true,
		TargetURIDecoded:     true,
		TargetQuery:          true,
		TargetBodyText:       true,
		TargetBodyJSONValues: true,
		TargetHeader:         true,
		TargetMethod:         true,
		TargetHost:           true,
		TargetClientIP:       true,
	}
	validActions = map[Action]bool{
		ActionAllow: true, ActionLog: true, ActionChallenge: true, ActionBlock: true,
	}
	validSeverities = map[Severity]bool{
		"": true, SeverityLow: true, SeverityMedium: true, SeverityHigh: true, SeverityCritical: true,
	}
	policyNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	ruleIDRE     = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)
	headerNameRE = regexp.MustCompile(`^[A-Za-z0-9!#$%&'*+\-.^_` + "`" + `|~]+$`)
)

// HeaderMatch describes a required header condition for exceptions.
type HeaderMatch struct {
	Name    string `yaml:"name"`
	Value   string `yaml:"value,omitempty"`   // exact value match (case-insensitive for value)
	Present *bool  `yaml:"present,omitempty"` // if true, header must exist (any value)
}

// Exceptions holds legacy and structured exception conditions.
// A rule is skipped if ANY legacy pattern matches the evaluated target,
// OR if any structured path/required-header condition is satisfied.
type Exceptions struct {
	// Patterns are legacy RE2 patterns matched against the rule's primary
	// evaluation surface (kept for Stage 1 compatibility).
	Patterns []string `yaml:"-"`

	// Paths are literal path prefixes; if the normalized request path
	// matches any, the rule is skipped.
	Paths []string `yaml:"paths,omitempty"`

	// RequiredHeaders are header conditions; if ALL listed headers match,
	// the rule is skipped. (An empty list means no header exception.)
	RequiredHeaders []HeaderMatch `yaml:"required_headers,omitempty"`

	compiledPatterns []*regexp.Regexp
}

// UnmarshalYAML accepts either a legacy sequence of regex strings or a
// mapping with paths/required_headers.
func (e *Exceptions) UnmarshalYAML(value *yaml.Node) error {
	switch value.Kind {
	case yaml.SequenceNode:
		var patterns []string
		if err := value.Decode(&patterns); err != nil {
			return err
		}
		e.Patterns = patterns
		return nil
	case yaml.MappingNode:
		// decode known fields
		type raw Exceptions
		var r raw
		if err := value.Decode(&r); err != nil {
			return err
		}
		e.Paths = r.Paths
		e.RequiredHeaders = r.RequiredHeaders
		return nil
	case 0, yaml.ScalarNode:
		// null/empty
		if value.Kind == yaml.ScalarNode && value.Tag == "!!null" {
			return nil
		}
		return fmt.Errorf("exceptions must be a list of regex strings or a mapping with paths/required_headers")
	default:
		return fmt.Errorf("exceptions must be a list of regex strings or a mapping")
	}
}

// IsZero reports whether no exception is configured.
func (e Exceptions) IsZero() bool {
	return len(e.Patterns) == 0 && len(e.Paths) == 0 && len(e.RequiredHeaders) == 0
}

// Predicate is one match condition. A predicate matches when its operator
// matches the selected target.
type Predicate struct {
	// Target selects the inspection surface.
	Target Target `yaml:"target"`
	// Header names the HTTP header when Target is "header".
	Header string `yaml:"header,omitempty"`
	// Pattern is an RE2 regex (legacy name: "pattern"; "regex" also accepted).
	Pattern string `yaml:"pattern,omitempty"`
	Regex   string `yaml:"regex,omitempty"`
	// ContainsAny matches if any token is a case-insensitive substring of
	// the target value.
	ContainsAny []string `yaml:"contains_any,omitempty"`
	// CIDR matches when the target (client_ip or host-resolved-as-ip) falls
	// within any listed CIDR. IPv4-mapped IPv6 addresses are normalized.
	CIDR []string `yaml:"cidr,omitempty"`

	compiledRE *regexp.Regexp
	cidrNets   []*net.IPNet
}

// EffectivePattern returns the configured regex pattern.
func (p *Predicate) EffectivePattern() string {
	if p.Regex != "" {
		return p.Regex
	}
	return p.Pattern
}

// Rule is a single declarative detection rule.
type Rule struct {
	ID          string   `yaml:"id"`
	Description string   `yaml:"description,omitempty"`
	Severity    Severity `yaml:"severity,omitempty"`

	// Legacy single-predicate form (Stage 1).
	Target Target `yaml:"target,omitempty"`
	// Pattern is the legacy regex field.
	Pattern string `yaml:"pattern,omitempty"`

	// Composite forms (Stage 2). When any is set, they take precedence over
	// the legacy target/pattern.
	AllOf []Predicate `yaml:"all_of,omitempty"`
	AnyOf []Predicate `yaml:"any_of,omitempty"`
	Match *Predicate  `yaml:"match,omitempty"`

	Action     Action     `yaml:"action"`
	StatusCode int        `yaml:"status_code,omitempty"`
	Exceptions Exceptions `yaml:"exceptions,omitempty"`

	// compiled legacy matcher (from target/pattern)
	legacy *Predicate
}

// Policy is a named bundle of rules that routes reference by name.
type Policy struct {
	Name  string `yaml:"name"`
	Rules []Rule `yaml:"rules"`
}

// Predicates returns the rule's effective predicates and mode.
// mode is "all_of", "any_of", or "single".
func (r *Rule) Predicates() (preds []Predicate, mode string) {
	switch {
	case len(r.AllOf) > 0:
		return r.AllOf, "all_of"
	case len(r.AnyOf) > 0:
		return r.AnyOf, "any_of"
	case r.Match != nil:
		return []Predicate{*r.Match}, "single"
	case r.legacy != nil:
		return []Predicate{*r.legacy}, "single"
	default:
		// legacy fields not compiled into legacy (shouldn't happen after Validate)
		p := Predicate{Target: r.Target, Pattern: r.Pattern}
		return []Predicate{p}, "single"
	}
}

// MatchRE returns the compiled regex for a legacy single-pattern rule.
// Kept for Stage 1 API compatibility.
func (r *Rule) MatchRE() *regexp.Regexp {
	if r.legacy != nil {
		return r.legacy.compiledRE
	}
	if len(r.AllOf) == 0 && len(r.AnyOf) == 0 && r.Match == nil {
		// not validated as legacy; maybe compiled as predicate
	}
	return nil
}

// ExceptionREs returns compiled legacy exception patterns.
func (r *Rule) ExceptionREs() []*regexp.Regexp { return r.Exceptions.compiledPatterns }

// Validate checks one rule and compiles its matchers.
func (r *Rule) Validate() []string {
	var issues []string

	if !validActions[r.Action] {
		issues = append(issues, fmt.Sprintf("action %q is not valid (want allow, log, challenge, or block)", r.Action))
	}
	if !validSeverities[r.Severity] {
		issues = append(issues, fmt.Sprintf("severity %q is not valid (want low, medium, high, critical, or empty)", r.Severity))
	}

	// Determine form.
	hasLegacy := r.Target != "" || r.Pattern != ""
	hasAll := len(r.AllOf) > 0
	hasAny := len(r.AnyOf) > 0
	hasMatch := r.Match != nil
	forms := 0
	if hasLegacy {
		forms++
	}
	if hasAll {
		forms++
	}
	if hasAny {
		forms++
	}
	if hasMatch {
		forms++
	}
	if forms == 0 {
		issues = append(issues, "rule must define a match condition (target+pattern, match, all_of, or any_of)")
	}
	if forms > 1 {
		issues = append(issues, "rule must use only one match form (legacy target+pattern, match, all_of, or any_of)")
	}

	if hasLegacy {
		p := Predicate{Target: r.Target, Pattern: r.Pattern}
		issues = append(issues, validatePredicate("legacy", &p)...)
		r.legacy = &p
	}
	if hasMatch {
		issues = append(issues, validatePredicate("match", r.Match)...)
	}
	for i := range r.AllOf {
		issues = append(issues, validatePredicate(fmt.Sprintf("all_of[%d]", i), &r.AllOf[i])...)
	}
	for i := range r.AnyOf {
		issues = append(issues, validatePredicate(fmt.Sprintf("any_of[%d]", i), &r.AnyOf[i])...)
	}

	// Status code discipline.
	switch r.Action {
	case ActionBlock, ActionChallenge:
		if r.StatusCode != 0 && (r.StatusCode < 400 || r.StatusCode > 599) {
			issues = append(issues, fmt.Sprintf("status_code %d is out of range (want 400-599 for block/challenge; 0 selects the default %d)", r.StatusCode, DefaultBlockStatusCode))
		}
	case ActionAllow, ActionLog:
		if r.StatusCode != 0 {
			issues = append(issues, "status_code must not be set for allow or log actions")
		}
	}

	// Exceptions.
	for i, pat := range r.Exceptions.Patterns {
		if len(pat) > MaxPatternLen {
			issues = append(issues, fmt.Sprintf("exceptions[%d]: pattern is %d bytes (max %d)", i, len(pat), MaxPatternLen))
			continue
		}
		re, err := regexp.Compile(pat)
		if err != nil {
			issues = append(issues, fmt.Sprintf("exceptions[%d]: does not compile as RE2: %v", i, err))
		} else {
			r.Exceptions.compiledPatterns = append(r.Exceptions.compiledPatterns, re)
		}
	}
	for i, p := range r.Exceptions.Paths {
		if p == "" || !strings.HasPrefix(p, "/") {
			issues = append(issues, fmt.Sprintf("exceptions.paths[%d]: %q must be an absolute path starting with '/'", i, p))
		}
		if strings.ContainsAny(p, " \t?#") {
			issues = append(issues, fmt.Sprintf("exceptions.paths[%d]: %q must not contain whitespace/query/fragment", i, p))
		}
	}
	for i, h := range r.Exceptions.RequiredHeaders {
		if h.Name == "" || !headerNameRE.MatchString(h.Name) {
			issues = append(issues, fmt.Sprintf("exceptions.required_headers[%d]: invalid header name %q", i, h.Name))
		}
		if h.Value == "" && (h.Present == nil || !*h.Present) {
			issues = append(issues, fmt.Sprintf("exceptions.required_headers[%d]: must set value or present: true", i))
		}
	}

	return issues
}

func validatePredicate(where string, p *Predicate) []string {
	var issues []string
	if !validTargets[p.Target] {
		issues = append(issues, fmt.Sprintf("%s: target %q is not valid (want one of %s)", where, p.Target, joinTargets()))
	}
	if p.Target == TargetHeader {
		if p.Header == "" || !headerNameRE.MatchString(p.Header) {
			issues = append(issues, fmt.Sprintf("%s: header target requires a valid header name", where))
		}
	} else if p.Header != "" {
		issues = append(issues, fmt.Sprintf("%s: header field is only valid when target is \"header\"", where))
	}

	pat := p.EffectivePattern()
	hasRegex := pat != ""
	hasContains := len(p.ContainsAny) > 0
	hasCIDR := len(p.CIDR) > 0
	ops := 0
	if hasRegex {
		ops++
	}
	if hasContains {
		ops++
	}
	if hasCIDR {
		ops++
	}
	if ops == 0 {
		issues = append(issues, fmt.Sprintf("%s: predicate must define regex/pattern, contains_any, or cidr", where))
	}
	if ops > 1 {
		issues = append(issues, fmt.Sprintf("%s: predicate must use only one operator (regex/pattern, contains_any, or cidr)", where))
	}

	if hasRegex {
		if len(pat) > MaxPatternLen {
			issues = append(issues, fmt.Sprintf("%s: pattern is %d bytes (max %d)", where, len(pat), MaxPatternLen))
		}
		re, err := regexp.Compile(pat)
		if err != nil {
			issues = append(issues, fmt.Sprintf("%s: pattern does not compile as RE2: %v", where, err))
		} else {
			p.compiledRE = re
		}
	}
	for i, tok := range p.ContainsAny {
		if tok == "" {
			issues = append(issues, fmt.Sprintf("%s: contains_any[%d] must not be empty", where, i))
		}
		if len(tok) > MaxContainsLen {
			issues = append(issues, fmt.Sprintf("%s: contains_any[%d] exceeds %d bytes", where, i, MaxContainsLen))
		}
	}
	for i, c := range p.CIDR {
		_, n, err := net.ParseCIDR(strings.TrimSpace(c))
		if err != nil {
			// allow bare IP as /32 or /128
			ip := parseIP(c)
			if ip == nil {
				issues = append(issues, fmt.Sprintf("%s: cidr[%d] %q is not a valid CIDR or IP", where, i, c))
				continue
			}
			bits := 32
			if ip.To4() == nil {
				bits = 128
			}
			n = &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}
		}
		p.cidrNets = append(p.cidrNets, n)
	}
	if hasCIDR && p.Target != TargetClientIP && p.Target != TargetHost {
		issues = append(issues, fmt.Sprintf("%s: cidr matching is only supported for client_ip or host targets", where))
	}
	if hasContains && p.Target == TargetBodyJSONValues {
		// allowed: contains_any will be applied per extracted value
	}
	return issues
}

func parseIP(s string) net.IP {
	s = strings.TrimSpace(s)
	// strip brackets/port
	if strings.HasPrefix(s, "[") {
		if h, _, err := net.SplitHostPort(s); err == nil {
			s = h
		} else {
			s = strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
		}
	} else if h, _, err := net.SplitHostPort(s); err == nil && strings.Contains(s, ":") {
		s = h
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return nil
	}
	return normalizeIP(ip)
}

// normalizeIP maps IPv4-mapped IPv6 addresses to IPv4 for consistent matching.
func normalizeIP(ip net.IP) net.IP {
	if ip == nil {
		return nil
	}
	if v4 := ip.To4(); v4 != nil {
		return v4
	}
	return ip.To16()
}

func ipInNets(ip net.IP, nets []*net.IPNet) bool {
	ip = normalizeIP(ip)
	if ip == nil {
		return false
	}
	for _, n := range nets {
		// normalize both sides for v4-mapped
		nip := normalizeIP(n.IP)
		if nip == nil {
			continue
		}
		if (nip.To4() != nil) != (ip.To4() != nil) {
			// family mismatch; also try comparing mapped forms
			if ip4 := ip.To4(); ip4 != nil {
				ip = ip4
			}
		}
		if n.Contains(ip) {
			return true
		}
		// Also check v4 against v4-mapped network
		if ip4 := ip.To4(); ip4 != nil && n.IP.To4() != nil && n.Contains(ip4) {
			return true
		}
	}
	return false
}

// ValidateAll validates a complete policy set.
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
