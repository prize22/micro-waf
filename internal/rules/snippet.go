package rules

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Finding is a generic scanner finding used to render a scoped rule snippet.
// It intentionally has no scanner-specific fields.
type Finding struct {
	Route     string `json:"route"`     // path prefix / route hint, e.g. /search
	Parameter string `json:"parameter"` // query/body parameter name, e.g. q
	Class     string `json:"class"`     // e.g. sqli, xss, cmdi, traversal
	Target    string `json:"target"`    // optional: query/body_text/body_json_values/uri_normalized
	Method    string `json:"method"`    // optional
	Detail    string `json:"detail"`    // optional human note
}

var classPatterns = map[string]string{
	// Covers UNION SELECT, UNION ALL SELECT, and comment/whitespace evasions.
	"sqli":      `(?i)(?:\bunion\b[\s/*+]+(?:all|distinct|select)\b[\s/*+]{0,40}\bselect\b|\bunion\b[\s/*+]+\bselect\b|\b(?:or|and)\b[\s/*+]+(?:'?[A-Za-z0-9_]+'?\s*=\s*'?[\w"]+'?|\d+\s*=\s*\d+|true\b)|--|#|/\*|\*/|;\s*(?:drop|alter|insert|update|delete|select|union)\b)`,
	"xss":       `(?i)(?:<\s*script\b|javascript:|onerror\s*=|onload\s*=|<\s*svg\b[^>]*\bon\w+\s*=)`,
	"cmdi":      "(?:[;|`]|\\$\\(|&&|\\|\\||\\b(?:wget|curl|nc|ncat|bash|sh)\\b\\s+)",
	"traversal": `(?i)(?:\.\./|\.\.\\|%2e%2e|%252e|/etc/passwd|/proc/self)`,
}

// RenderSnippet renders findings as a scoped YAML policy/rule snippet.
// The snippet is intentionally conservative: it scopes by path/parameter where possible
// and uses a class-based starter pattern that should be reviewed/tightened.
func RenderSnippet(findings []Finding) (string, error) {
	if len(findings) == 0 {
		return "", fmt.Errorf("no findings provided")
	}
	// Group by route+class+target.
	type key struct {
		route  string
		class  string
		target string
		method string
	}
	group := map[key][]Finding{}
	order := []key{}
	for _, f := range findings {
		f.Route = strings.TrimSpace(f.Route)
		f.Parameter = strings.TrimSpace(f.Parameter)
		f.Class = strings.ToLower(strings.TrimSpace(f.Class))
		f.Target = strings.TrimSpace(f.Target)
		f.Method = strings.ToUpper(strings.TrimSpace(f.Method))
		if f.Route == "" {
			f.Route = "/"
		}
		if f.Class == "" {
			f.Class = "sqli"
		}
		if f.Target == "" {
			f.Target = "query"
		}
		k := key{route: f.Route, class: f.Class, target: f.Target, method: f.Method}
		if _, ok := group[k]; !ok {
			order = append(order, k)
		}
		group[k] = append(group[k], f)
	}
	sort.Slice(order, func(i, j int) bool {
		if order[i].route != order[j].route {
			return order[i].route < order[j].route
		}
		if order[i].class != order[j].class {
			return order[i].class < order[j].class
		}
		if order[i].target != order[j].target {
			return order[i].target < order[j].target
		}
		return order[i].method < order[j].method
	})

	var b strings.Builder
	b.WriteString("# Generated rule snippet (review/tighten before enforcing)\n")
	b.WriteString("# Scope is intentionally narrow: route/method/parameter-aware where provided.\n")
	b.WriteString("policies:\n")
	b.WriteString("  - name: snippet-generated\n")
	b.WriteString("    rules:\n")
	for idx, k := range order {
		fs := group[k]
		params := map[string]bool{}
		for _, f := range fs {
			if f.Parameter != "" {
				params[f.Parameter] = true
			}
		}
		paramList := make([]string, 0, len(params))
		for p := range params {
			paramList = append(paramList, p)
		}
		sort.Strings(paramList)

		pattern := classPatterns[k.class]
		if pattern == "" {
			pattern = `(?i)(?:<\s*script\b|\bunion\b[\s/*+]+\bselect\b|\$\(|\.\./)`
		}
		paramPattern := pattern
		if len(paramList) > 0 && (k.target == "query" || k.target == "body_text") {
			quoted := make([]string, 0, len(paramList))
			for _, p := range paramList {
				quoted = append(quoted, regexp.QuoteMeta(p))
			}
			// Scope to the named parameter's value only (up to & / newline / end), not
			// "param exists somewhere and payload appears elsewhere".
			paramPattern = fmt.Sprintf("(?i)(?:^|[&\\r\\n])(?:%s)=[^&\\r\\n]*(?:%s)", strings.Join(quoted, "|"), trimRegexPrefix(pattern))
		}

		id := fmt.Sprintf("snippet-%s-%d", sanitizeID(k.class), idx+1)
		b.WriteString(fmt.Sprintf("      - id: %s\n", id))
		b.WriteString(fmt.Sprintf("        description: %s finding for %s (review before enforce)\n", k.class, k.route))
		b.WriteString("        severity: high\n")
		b.WriteString("        all_of:\n")
		b.WriteString("          - target: uri_normalized\n")
		b.WriteString(fmt.Sprintf("            pattern: %s\n", quoteYAML(routePrefixPattern(k.route))))
		if k.method != "" {
			b.WriteString("          - target: method\n")
			b.WriteString(fmt.Sprintf("            pattern: %s\n", quoteYAML("^"+regexp.QuoteMeta(k.method)+"$")))
		}
		b.WriteString(fmt.Sprintf("          - target: %s\n", k.target))
		b.WriteString(fmt.Sprintf("            regex: %s\n", quoteYAML(paramPattern)))
		b.WriteString("        action: block\n")
		b.WriteString("        status_code: 403\n")
		if len(paramList) > 0 {
			b.WriteString("        # scoped parameters: " + strings.Join(paramList, ", ") + "\n")
		}
	}
	return b.String(), nil
}

func routePrefixPattern(route string) string {
	route = strings.TrimSpace(route)
	if route == "" || route == "/" {
		return "^/"
	}
	if !strings.HasPrefix(route, "/") {
		route = "/" + route
	}
	route = strings.TrimRight(route, "/")
	if route == "" {
		return "^/"
	}
	return "^" + regexp.QuoteMeta(route) + "(?:$|[/?#])"
}

func sanitizeID(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.ReplaceAll(s, " ", "-")
	re := regexp.MustCompile(`[^a-z0-9._:-]+`)
	s = re.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-")
	if s == "" {
		return "finding"
	}
	return s
}

func trimRegexPrefix(p string) string {
	p = strings.TrimPrefix(p, "(?i)")
	p = strings.TrimSpace(p)
	if strings.HasPrefix(p, "(?:") && strings.HasSuffix(p, ")") {
		return p
	}
	return "(?:" + p + ")"
}

func quoteYAML(s string) string {
	// Use JSON quoting but unescape HTML-safe sequences so regex stays readable/valid.
	b, _ := json.Marshal(s)
	out := string(b)
	out = strings.ReplaceAll(out, "\\u003c", "<")
	out = strings.ReplaceAll(out, "\\u003e", ">")
	out = strings.ReplaceAll(out, "\\u0026", "&")
	return out
}
