package rules

import (
	"net"
	"sort"
	"strings"

	"github.com/prize22/micro-waf/internal/normalize"
)

// Request is the original request metadata evaluated by the engine.
// The engine never mutates it; normalized views are derived internally.
type Request struct {
	Method      string
	Host        string              // host or host:port
	Path        string              // raw path as received
	RawQuery    string              // raw query string (without leading '?')
	Headers     map[string][]string // original header map
	BodyText    string              // decoded body text (may be empty)
	BodyJSON    []byte              // raw JSON body (may be nil)
	ClientIP    string              // client IP string (may be empty)
	ContentType string              // request content type (for body decoding)
}

// Normalized holds derived views used for matching. It is safe to log
// alongside the original request metadata.
type Normalized struct {
	Method        string
	Host          string
	ClientIP      string
	Path          normalize.PathResult
	Query         string
	QueryFlags    normalize.Flags
	BodyText      string
	BodyTextFlags normalize.Flags
	JSONValues    []string
	JSONFlags     normalize.Flags
	Headers       map[string]string // canonicalized single-value view (lowercased name -> joined value)
	Normalization []string          // aggregate flag labels
}

// Evidence is a bounded snippet explaining why a predicate matched.
type Evidence struct {
	Target  string `json:"target"`
	Value   string `json:"value"`
	Pattern string `json:"pattern,omitempty"`
	Detail  string `json:"detail,omitempty"`
}

// MatchResult is the structured outcome of a rule match.
type MatchResult struct {
	RuleID     string   `json:"rule_id"`
	Policy     string   `json:"policy"`
	Severity   Severity `json:"severity,omitempty"`
	Action     Action   `json:"action"`
	StatusCode int      `json:"status_code"`
	Target     string   `json:"target,omitempty"`
	Evidence   Evidence `json:"evidence"`
	Flags      []string `json:"flags,omitempty"`
}

// Engine evaluates compiled policies against requests.
type Engine struct {
	limits      normalize.Limits
	disabledIDs map[string]bool
}

// NewEngine creates an engine with the given normalization limits.
func NewEngine(limits normalize.Limits) *Engine {
	if limits.MaxDecodeRounds <= 0 {
		limits = normalize.DefaultLimits()
	}
	return &Engine{limits: limits, disabledIDs: map[string]bool{}}
}

// SetDisabledRuleIDs configures exact rule IDs to skip (native/virtual-patch kill-switch).
func (e *Engine) SetDisabledRuleIDs(ids []string) {
	m := map[string]bool{}
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id != "" {
			m[id] = true
		}
	}
	e.disabledIDs = m
}

// Normalize derives bounded, audit-safe views from req.
func (e *Engine) Normalize(req Request) Normalized {
	n := Normalized{
		Method:  strings.ToUpper(strings.TrimSpace(req.Method)),
		Host:    normalizeHost(req.Host),
		Headers: canonicalHeaders(req.Headers),
	}
	n.ClientIP = normalizeClientIP(req.ClientIP)

	n.Path = normalize.NormalizePath(req.Path, e.limits)

	// Query: iterative decode for matching view (+ treated as space, malformed
	// escapes tolerated) so one bad %xx cannot hide the rest of the query.
	qDec, qFlags, _ := normalize.DecodeQueryIterative(req.RawQuery, e.limits.MaxDecodeRounds)
	n.Query = qDec
	n.QueryFlags = qFlags

	// Body text: normalize control chars/whitespace for matching but also
	// provide a decoded view. Form-encoded bodies decode '+' as space.
	btDec := req.BodyText
	var btFlags normalize.Flags
	ct := strings.ToLower(req.ContentType)
	if strings.Contains(ct, "application/x-www-form-urlencoded") || ct == "" && looksFormEncoded(req.BodyText) {
		btDec, btFlags, _ = normalize.DecodeQueryIterative(req.BodyText, e.limits.MaxDecodeRounds)
	} else {
		btDec, btFlags, _ = normalize.DecodeIterative(req.BodyText, e.limits.MaxDecodeRounds)
	}
	// Also collapse control chars for matching stability.
	btNorm := normalize.NormalizeText(btDec)
	n.BodyText = btNorm.Normalized
	n.BodyTextFlags = mergeFlags(btFlags, btNorm.Flags)

	if len(req.BodyJSON) > 0 {
		jr := normalize.ExtractJSONValues(req.BodyJSON, e.limits)
		n.JSONValues = jr.Values
		n.JSONFlags = jr.Flags
	} else if strings.TrimSpace(req.BodyText) != "" {
		// Best-effort: try parsing body text as JSON for body_json_values target.
		jr := normalize.ExtractJSONValues([]byte(req.BodyText), e.limits)
		// Only keep values if it actually parsed as JSON.
		if !jr.Flags.JSONParseError {
			n.JSONValues = jr.Values
			n.JSONFlags = jr.Flags
		}
	}

	n.Normalization = aggregateFlags(n.Path.Flags, n.QueryFlags, n.BodyTextFlags, n.JSONFlags)
	return n
}

// Evaluate evaluates all policies in order and returns all matches.
// The caller decides how to act (block on first block, etc.).
func (e *Engine) Evaluate(policies []Policy, req Request) ([]MatchResult, Normalized) {
	norm := e.Normalize(req)
	var out []MatchResult
	for pi := range policies {
		p := &policies[pi]
		for ri := range p.Rules {
			r := &p.Rules[ri]
			if mr, ok := e.evalRule(p.Name, r, req, norm); ok {
				out = append(out, mr)
			}
		}
	}
	return out, norm
}

// EvaluateFirst returns the first matching rule result (by policy/rule order).
func (e *Engine) EvaluateFirst(policies []Policy, req Request) (*MatchResult, Normalized) {
	norm := e.Normalize(req)
	for pi := range policies {
		p := &policies[pi]
		for ri := range p.Rules {
			r := &p.Rules[ri]
			if mr, ok := e.evalRule(p.Name, r, req, norm); ok {
				return &mr, norm
			}
		}
	}
	return nil, norm
}

func (e *Engine) evalRule(policy string, r *Rule, req Request, norm Normalized) (MatchResult, bool) {
	if e.disabledIDs != nil && e.disabledIDs[r.ID] {
		return MatchResult{}, false
	}
	// Exceptions first.
	if ruleExcepted(r, req, norm) {
		return MatchResult{}, false
	}

	preds, mode := r.Predicates()
	matched, ev, target := evalPredicates(preds, mode, norm)
	if !matched {
		return MatchResult{}, false
	}

	status := r.StatusCode
	if (r.Action == ActionBlock || r.Action == ActionChallenge) && status == 0 {
		status = DefaultBlockStatusCode
	}

	// Attach normalization flags relevant to evidence target.
	flags := norm.Normalization
	return MatchResult{
		RuleID:     r.ID,
		Policy:     policy,
		Severity:   r.Severity,
		Action:     r.Action,
		StatusCode: status,
		Target:     target,
		Evidence:   ev,
		Flags:      flags,
	}, true
}

func ruleExcepted(r *Rule, req Request, norm Normalized) bool {
	ex := r.Exceptions
	// Legacy pattern exceptions: match against the rule's primary target value.
	// For safety, only apply to URI/header/method/host/client_ip targets; query/body
	// pattern exceptions are too broad (a benign param/token can exempt the whole request).
	if len(ex.compiledPatterns) > 0 {
		preds, _ := r.Predicates()
		target := TargetURINormalized
		header := ""
		if len(preds) > 0 {
			target = preds[0].Target
			header = preds[0].Header
		}
		switch target {
		case TargetURINormalized, TargetURIRaw, TargetURIDecoded, TargetHeader, TargetMethod, TargetHost, TargetClientIP:
			values := targetValues(target, header, norm)
			for _, re := range ex.compiledPatterns {
				for _, v := range values {
					if re.MatchString(v) {
						return true
					}
				}
			}
		default:
			// ignore legacy broad patterns for query/body/json targets
		}
	}

	// Path exceptions.
	if len(ex.Paths) > 0 {
		p := norm.Path.Normalized
		for _, prefix := range ex.Paths {
			if pathMatchesPrefix(p, prefix) {
				return true
			}
		}
	}

	// Required headers: all listed must match.
	if len(ex.RequiredHeaders) > 0 {
		allMatch := true
		for _, hm := range ex.RequiredHeaders {
			if !headerMatches(hm, req.Headers) {
				allMatch = false
				break
			}
		}
		if allMatch {
			return true
		}
	}
	return false
}

func pathMatchesPrefix(path, prefix string) bool {
	if prefix == "/" {
		return true
	}
	if path == prefix {
		return true
	}
	return strings.HasPrefix(path, prefix+"/")
}

func headerMatches(hm HeaderMatch, headers map[string][]string) bool {
	vals := headerValues(headers, hm.Name)
	if len(vals) == 0 {
		return false
	}
	if hm.Present != nil && *hm.Present && hm.Value == "" {
		return true
	}
	if hm.Value == "" {
		return len(vals) > 0
	}
	want := strings.ToLower(hm.Value)
	for _, v := range vals {
		if strings.ToLower(v) == want {
			return true
		}
	}
	return false
}

func evalPredicates(preds []Predicate, mode string, norm Normalized) (bool, Evidence, string) {
	if len(preds) == 0 {
		return false, Evidence{}, ""
	}
	switch mode {
	case "all_of":
		var first Evidence
		var firstTarget string
		for i := range preds {
			ok, ev, tgt := evalPredicate(&preds[i], norm)
			if !ok {
				return false, Evidence{}, ""
			}
			if i == 0 {
				first = ev
				firstTarget = tgt
			}
		}
		// Evidence reports the first predicate; include count hint.
		first.Detail = "all_of matched"
		return true, first, firstTarget
	case "any_of", "single":
		for i := range preds {
			ok, ev, tgt := evalPredicate(&preds[i], norm)
			if ok {
				return true, ev, tgt
			}
		}
		return false, Evidence{}, ""
	default:
		for i := range preds {
			ok, ev, tgt := evalPredicate(&preds[i], norm)
			if ok {
				return true, ev, tgt
			}
		}
		return false, Evidence{}, ""
	}
}

func evalPredicate(p *Predicate, norm Normalized) (bool, Evidence, string) {
	values := targetValues(p.Target, p.Header, norm)
	tgt := string(p.Target)
	if p.Target == TargetHeader && p.Header != "" {
		tgt = "header:" + p.Header
	}

	// Regex
	if p.compiledRE != nil {
		for _, v := range values {
			if loc := p.compiledRE.FindStringIndex(v); loc != nil {
				snippet := evidenceSnippet(v, loc[0], loc[1])
				return true, Evidence{Target: tgt, Value: snippet, Pattern: p.compiledRE.String()}, tgt
			}
		}
		return false, Evidence{}, tgt
	}

	// ContainsAny (case-insensitive)
	if len(p.ContainsAny) > 0 {
		for _, v := range values {
			lv := strings.ToLower(v)
			for _, tok := range p.ContainsAny {
				lt := strings.ToLower(tok)
				if idx := strings.Index(lv, lt); idx >= 0 {
					snippet := evidenceSnippet(v, idx, idx+len(tok))
					return true, Evidence{Target: tgt, Value: snippet, Detail: "contains_any:" + tok}, tgt
				}
			}
		}
		return false, Evidence{}, tgt
	}

	// CIDR
	if len(p.cidrNets) > 0 {
		for _, v := range values {
			ip := parseIP(v)
			if ip == nil {
				continue
			}
			if ipInNets(ip, p.cidrNets) {
				return true, Evidence{Target: tgt, Value: normalize.Truncate(ip.String(), normalize.MaxEvidenceLen), Detail: "cidr_match"}, tgt
			}
		}
		return false, Evidence{}, tgt
	}
	return false, Evidence{}, tgt
}

func targetValues(target Target, header string, norm Normalized) []string {
	switch target {
	case TargetURINormalized:
		return []string{norm.Path.Normalized}
	case TargetURIRaw:
		if norm.Path.Original == "" {
			return []string{"/"}
		}
		return []string{norm.Path.Original}
	case TargetURIDecoded:
		if norm.Path.Decoded == "" {
			return []string{norm.Path.Normalized}
		}
		// Return decoded (pre-collapse) and normalized to preserve traversal signals
		// while still allowing canonical matching.
		if norm.Path.Decoded == norm.Path.Normalized {
			return []string{norm.Path.Decoded}
		}
		return []string{norm.Path.Decoded, norm.Path.Normalized}
	case TargetQuery:
		if norm.Query == "" {
			return nil
		}
		return []string{norm.Query}
	case TargetBodyText:
		if norm.BodyText == "" {
			return nil
		}
		return []string{norm.BodyText}
	case TargetBodyJSONValues:
		return norm.JSONValues
	case TargetHeader:
		if header == "" {
			return nil
		}
		// Look up canonicalized; also try original-case-insensitive.
		key := strings.ToLower(header)
		if v, ok := norm.Headers[key]; ok && v != "" {
			return []string{v}
		}
		return nil
	case TargetMethod:
		if norm.Method == "" {
			return nil
		}
		return []string{norm.Method}
	case TargetHost:
		if norm.Host == "" {
			return nil
		}
		return []string{norm.Host}
	case TargetClientIP:
		if norm.ClientIP == "" {
			return nil
		}
		return []string{norm.ClientIP}
	default:
		return nil
	}
}

func evidenceSnippet(s string, start, end int) string {
	if start < 0 {
		start = 0
	}
	if end > len(s) {
		end = len(s)
	}
	// Window around the match.
	const window = 80
	lo := start - window
	if lo < 0 {
		lo = 0
	}
	hi := end + window
	if hi > len(s) {
		hi = len(s)
	}
	// align to rune boundaries
	for lo > 0 && !isRuneStart(s[lo]) {
		lo--
	}
	for hi < len(s) && !isRuneStart(s[hi]) {
		hi++
	}
	snippet := s[lo:hi]
	prefix := ""
	suffix := ""
	if lo > 0 {
		prefix = "…"
	}
	if hi < len(s) {
		suffix = "…"
	}
	snippet = prefix + snippet + suffix
	return normalize.Truncate(snippet, normalize.MaxEvidenceLen)
}

func isRuneStart(b byte) bool {
	return b&0xC0 != 0x80
}

func canonicalHeaders(h map[string][]string) map[string]string {
	out := make(map[string]string, len(h))
	for k, vals := range h {
		if len(vals) == 0 {
			continue
		}
		out[strings.ToLower(k)] = strings.Join(vals, ", ")
	}
	return out
}

func headerValues(h map[string][]string, name string) []string {
	if h == nil {
		return nil
	}
	// Direct lookup first
	if vals, ok := h[name]; ok {
		return vals
	}
	lower := strings.ToLower(name)
	for k, vals := range h {
		if strings.ToLower(k) == lower {
			return vals
		}
	}
	return nil
}

func normalizeHost(h string) string {
	h = strings.TrimSpace(strings.ToLower(h))
	if h == "" {
		return ""
	}
	// Strip port
	if strings.HasPrefix(h, "[") {
		if host, _, err := net.SplitHostPort(h); err == nil {
			return host
		}
		return h
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		return host
	}
	return h
}

func normalizeClientIP(s string) string {
	ip := parseIP(s)
	if ip == nil {
		return strings.TrimSpace(s)
	}
	return ip.String()
}

func looksFormEncoded(s string) bool {
	if s == "" {
		return false
	}
	st := strings.TrimSpace(s)
	if st == "" {
		return false
	}
	if st[0] == '{' || st[0] == '[' || st[0] == '<' {
		return false
	}
	return strings.Contains(s, "=") && !strings.ContainsAny(st, "\n\r")
}

func aggregateFlags(flags ...normalize.Flags) []string {
	seen := map[string]bool{}
	for _, f := range flags {
		for _, l := range f.Labels() {
			seen[l] = true
		}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func mergeFlags(a, b normalize.Flags) normalize.Flags {
	// duplicate of normalize.mergeFlags but unexported there; keep local.
	return normalize.Flags{
		OverEncoded:       a.OverEncoded || b.OverEncoded,
		DecodeLoop:        a.DecodeLoop || b.DecodeLoop,
		InvalidEncoding:   a.InvalidEncoding || b.InvalidEncoding,
		ControlChars:      a.ControlChars || b.ControlChars,
		NullByte:          a.NullByte || b.NullByte,
		Backslash:         a.Backslash || b.Backslash,
		DoubleSlash:       a.DoubleSlash || b.DoubleSlash,
		DotSegment:        a.DotSegment || b.DotSegment,
		Traversal:         a.Traversal || b.Traversal,
		InvalidUTF8:       a.InvalidUTF8 || b.InvalidUTF8,
		JSONDepthExceeded: a.JSONDepthExceeded || b.JSONDepthExceeded,
		JSONValueCap:      a.JSONValueCap || b.JSONValueCap,
		JSONByteCap:       a.JSONByteCap || b.JSONByteCap,
		JSONParseError:    a.JSONParseError || b.JSONParseError,
	}
}
