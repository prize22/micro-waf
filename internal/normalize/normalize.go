// Package normalize provides bounded, audit-safe request normalization.
//
// The normalizer never mutates the original request metadata. It produces
// normalized views used for rule matching and returns flags describing any
// suspicious encoding or structural anomaly so the engine can surface them
// as evidence.
package normalize

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// DefaultMaxDecodeRounds bounds iterative percent-decoding. It prevents
	// decode loops and limits over-encoding amplification.
	DefaultMaxDecodeRounds = 3

	// DefaultMaxJSONDepth bounds JSON nesting during value extraction.
	DefaultMaxJSONDepth = 20

	// DefaultMaxJSONValues bounds how many scalar values are extracted.
	DefaultMaxJSONValues = 256

	// DefaultMaxJSONBytes bounds total bytes collected from JSON values.
	DefaultMaxJSONBytes = 64 * 1024

	// MaxEvidenceLen is the maximum length of an evidence snippet returned
	// in match results.
	MaxEvidenceLen = 256
)

// Limits controls normalization bounds.
type Limits struct {
	MaxDecodeRounds int
	MaxJSONDepth    int
	MaxJSONValues   int
	MaxJSONBytes    int
}

// DefaultLimits returns safe defaults.
func DefaultLimits() Limits {
	return Limits{
		MaxDecodeRounds: DefaultMaxDecodeRounds,
		MaxJSONDepth:    DefaultMaxJSONDepth,
		MaxJSONValues:   DefaultMaxJSONValues,
		MaxJSONBytes:    DefaultMaxJSONBytes,
	}
}

func (l Limits) withDefaults() Limits {
	d := DefaultLimits()
	if l.MaxDecodeRounds <= 0 {
		l.MaxDecodeRounds = d.MaxDecodeRounds
	}
	if l.MaxJSONDepth <= 0 {
		l.MaxJSONDepth = d.MaxJSONDepth
	}
	if l.MaxJSONValues <= 0 {
		l.MaxJSONValues = d.MaxJSONValues
	}
	if l.MaxJSONBytes <= 0 {
		l.MaxJSONBytes = d.MaxJSONBytes
	}
	return l
}

// Flags describe anomalies observed during normalization.
type Flags struct {
	OverEncoded       bool
	DecodeLoop        bool
	InvalidEncoding   bool
	ControlChars      bool
	NullByte          bool
	Backslash         bool
	DoubleSlash       bool
	DotSegment        bool
	Traversal         bool
	InvalidUTF8       bool
	JSONDepthExceeded bool
	JSONValueCap      bool
	JSONByteCap       bool
	JSONParseError    bool
}

// Labels returns stable, sorted flag names for evidence/logging.
func (f Flags) Labels() []string {
	var out []string
	if f.OverEncoded {
		out = append(out, "over_encoded")
	}
	if f.DecodeLoop {
		out = append(out, "decode_loop")
	}
	if f.InvalidEncoding {
		out = append(out, "invalid_encoding")
	}
	if f.ControlChars {
		out = append(out, "control_chars")
	}
	if f.NullByte {
		out = append(out, "null_byte")
	}
	if f.Backslash {
		out = append(out, "backslash")
	}
	if f.DoubleSlash {
		out = append(out, "double_slash")
	}
	if f.DotSegment {
		out = append(out, "dot_segment")
	}
	if f.Traversal {
		out = append(out, "path_traversal")
	}
	if f.InvalidUTF8 {
		out = append(out, "invalid_utf8")
	}
	if f.JSONDepthExceeded {
		out = append(out, "json_depth_exceeded")
	}
	if f.JSONValueCap {
		out = append(out, "json_value_cap")
	}
	if f.JSONByteCap {
		out = append(out, "json_byte_cap")
	}
	if f.JSONParseError {
		out = append(out, "json_parse_error")
	}
	sort.Strings(out)
	return out
}

// PathResult is the normalized view of a request path.
type PathResult struct {
	Original   string
	Decoded    string // percent-decoded (pre-collapse) path view
	Normalized string // canonical collapsed path
	Flags      Flags
	Rounds     int
}

// TextResult is a normalized text view.
type TextResult struct {
	Original   string
	Normalized string
	Flags      Flags
}

// JSONResult holds extracted JSON scalar values.
type JSONResult struct {
	Values []string
	Flags  Flags
}

// DecodeIterative percent-decodes s repeatedly up to maxRounds.
// It decodes percent-encoding only (not '+'). It stops when a round
// produces no change. Flags record over-encoding, loops, invalid encoding,
// NUL/control chars, and invalid UTF-8.
// Malformed percent escapes are left in place (flagged) while valid
// sequences in the same string continue to decode.
func DecodeIterative(s string, maxRounds int) (string, Flags, int) {
	return decodeIterative(s, maxRounds, false)
}

// DecodeQueryIterative percent-decodes a query string repeatedly up to
// maxRounds. It treats '+' as space (application/x-www-form-urlencoded)
// and tolerates malformed percent escapes by leaving them in place while
// still decoding valid sequences.
func DecodeQueryIterative(s string, maxRounds int) (string, Flags, int) {
	return decodeIterative(s, maxRounds, true)
}

func decodeIterative(s string, maxRounds int, plusAsSpace bool) (string, Flags, int) {
	if maxRounds <= 0 {
		maxRounds = DefaultMaxDecodeRounds
	}
	var flags Flags
	flags.InvalidUTF8 = !utf8.ValidString(s)
	flags.ControlChars, flags.NullByte = scanControl(s)

	cur := s
	seen := map[string]int{cur: 0}
	for round := 1; round <= maxRounds; round++ {
		dec, changed, invalid := decodeOnceTolerant(cur, plusAsSpace)
		if invalid {
			flags.InvalidEncoding = true
		}
		if !changed {
			// even if invalid escapes exist, no further progress possible
			return dec, flags, round - 1
		}
		// Track anomalies seen in decoded form.
		if !utf8.ValidString(dec) {
			flags.InvalidUTF8 = true
		}
		c, n := scanControl(dec)
		if c {
			flags.ControlChars = true
		}
		if n {
			flags.NullByte = true
		}
		if _, ok := seen[dec]; ok {
			flags.DecodeLoop = true
			return dec, flags, round
		}
		seen[dec] = round
		cur = dec
	}

	// Still encoded after max rounds?
	if strings.IndexByte(cur, '%') >= 0 && looksEncoded(cur) {
		flags.OverEncoded = true
	}
	return cur, flags, maxRounds
}

// decodeOnceTolerant decodes one pass of percent-encoding. Malformed
// escapes are copied through unchanged (and reported) so the rest of the
// string can still be inspected.
func decodeOnceTolerant(s string, plusAsSpace bool) (out string, changed, invalid bool) {
	if strings.IndexByte(s, '%') < 0 && (!plusAsSpace || !strings.ContainsRune(s, '+')) {
		return s, false, false
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if plusAsSpace && c == '+' {
			b.WriteByte(' ')
			changed = true
			continue
		}
		if c != '%' {
			b.WriteByte(c)
			continue
		}
		if i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]) {
			hi := unhex(s[i+1])
			lo := unhex(s[i+2])
			b.WriteByte(hi<<4 | lo)
			changed = true
			i += 2
			continue
		}
		// Malformed escape: keep literal bytes.
		b.WriteByte(c)
		invalid = true
	}
	return b.String(), changed, invalid
}

func unhex(b byte) byte {
	switch {
	case b >= '0' && b <= '9':
		return b - '0'
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10
	default:
		return 0
	}
}

func looksEncoded(s string) bool {
	for i := 0; i+2 < len(s); i++ {
		if s[i] != '%' {
			continue
		}
		if isHex(s[i+1]) && isHex(s[i+2]) {
			return true
		}
	}
	return false
}

func isHex(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func scanControl(s string) (hasControl, hasNull bool) {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b == 0x00 {
			hasNull = true
			hasControl = true
			continue
		}
		if b < 0x20 || b == 0x7f {
			hasControl = true
		}
	}
	return
}

// NormalizePath produces a canonical path view for rule matching.
// It does not mutate the original. It:
//  1. flags control chars / NUL / invalid UTF-8 in the original,
//  2. converts backslashes to slashes,
//  3. iteratively percent-decodes (bounded),
//  4. collapses duplicate slashes,
//  5. resolves "." and ".." lexically (never escaping root),
//  6. ensures a leading slash.
func NormalizePath(raw string, limits Limits) PathResult {
	limits = limits.withDefaults()
	res := PathResult{Original: raw}
	if raw == "" {
		res.Decoded = "/"
		res.Normalized = "/"
		return res
	}

	// Work on a copy; never touch the original.
	s := raw

	// Flag control chars / NUL in the raw form.
	c, n := scanControl(s)
	if c {
		res.Flags.ControlChars = true
	}
	if n {
		res.Flags.NullByte = true
	}
	if !utf8.ValidString(s) {
		res.Flags.InvalidUTF8 = true
	}
	if strings.IndexByte(s, '\\') >= 0 {
		res.Flags.Backslash = true
		s = strings.ReplaceAll(s, "\\", "/")
	}

	// Iterative decode.
	decoded, decFlags, rounds := DecodeIterative(s, limits.MaxDecodeRounds)
	res.Rounds = rounds
	res.Flags = mergeFlags(res.Flags, decFlags)

	// Strip fragment/query if someone passed a raw URI by mistake; the
	// caller should pass path-only, but be defensive.
	if i := strings.IndexAny(decoded, "?#"); i >= 0 {
		decoded = decoded[:i]
	}
	res.Decoded = decoded
	if res.Decoded == "" {
		res.Decoded = "/"
	}

	// Collapse slashes and resolve dot-segments.
	if strings.Contains(decoded, "//") {
		res.Flags.DoubleSlash = true
	}
	cleaned, dot, trav := cleanPath(decoded)
	if dot {
		res.Flags.DotSegment = true
	}
	if trav {
		res.Flags.Traversal = true
	}

	// Final control-char scan after decode+clean (e.g. %00 decoded).
	c, n = scanControl(cleaned)
	if c {
		res.Flags.ControlChars = true
	}
	if n {
		res.Flags.NullByte = true
	}

	res.Normalized = cleaned
	return res
}

// cleanPath lexically resolves "." and ".." segments and collapses slashes.
// It returns the cleaned path, whether any dot-segment was seen, and
// whether traversal above root was attempted.
func cleanPath(p string) (clean string, hadDot, hadTraversal bool) {
	if p == "" {
		return "/", false, false
	}
	// Ensure leading slash.
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	// Preserve trailing slash meaning only not relevant after collapse;
	// we normalize to no trailing slash except root.
	parts := strings.Split(p, "/")
	out := make([]string, 0, len(parts))
	for _, seg := range parts {
		if seg == "" {
			// empty segment from leading/double/trailing slash
			continue
		}
		if seg == "." {
			hadDot = true
			continue
		}
		if seg == ".." {
			hadDot = true
			if len(out) == 0 {
				hadTraversal = true
				continue
			}
			out = out[:len(out)-1]
			continue
		}
		out = append(out, seg)
	}
	if len(out) == 0 {
		return "/", hadDot, hadTraversal
	}
	return "/" + strings.Join(out, "/"), hadDot, hadTraversal
}

// NormalizeText produces a lowercased, control-char-scrubbed, whitespace-
// collapsed view for matching. The original is never mutated.
func NormalizeText(s string) TextResult {
	res := TextResult{Original: s}
	if !utf8.ValidString(s) {
		res.Flags.InvalidUTF8 = true
	}
	var b strings.Builder
	b.Grow(len(s))
	lastSpace := false
	for _, r := range s {
		if r == 0 {
			res.Flags.NullByte = true
			res.Flags.ControlChars = true
			// drop NUL
			continue
		}
		if r < 0x20 || r == 0x7f {
			res.Flags.ControlChars = true
			// normalize control/whitespace to a single space
			if !lastSpace {
				b.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		if unicode.IsSpace(r) {
			if !lastSpace {
				b.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		b.WriteRune(unicode.ToLower(r))
		lastSpace = false
	}
	res.Normalized = strings.TrimSpace(b.String())
	return res
}

// ExtractJSONValues parses body as JSON and returns scalar string values
// (strings, numbers, bools, null rendered as "null") with depth/size caps.
// It never panics on hostile input.
func ExtractJSONValues(body []byte, limits Limits) JSONResult {
	limits = limits.withDefaults()
	var res JSONResult
	if len(bytes.TrimSpace(body)) == 0 {
		return res
	}

	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		res.Flags.JSONParseError = true
		return res
	}

	totalBytes := 0
	var walk func(any, int)
	walk = func(node any, depth int) {
		if len(res.Values) >= limits.MaxJSONValues {
			res.Flags.JSONValueCap = true
			return
		}
		if totalBytes >= limits.MaxJSONBytes {
			res.Flags.JSONByteCap = true
			return
		}
		if depth > limits.MaxJSONDepth {
			res.Flags.JSONDepthExceeded = true
			return
		}
		switch x := node.(type) {
		case map[string]any:
			// Stable-ish order not required for matching; iterate map.
			for k, vv := range x {
				// Also consider keys? Attackers can hide payloads in keys.
				// Include key as a value surface (bounded) to avoid blind spot.
				if !addJSONValue(&res, k, &totalBytes, limits) {
					return
				}
				walk(vv, depth+1)
				if len(res.Values) >= limits.MaxJSONValues {
					res.Flags.JSONValueCap = true
					return
				}
				if totalBytes >= limits.MaxJSONBytes {
					res.Flags.JSONByteCap = true
					return
				}
			}
		case []any:
			for _, vv := range x {
				walk(vv, depth+1)
				if len(res.Values) >= limits.MaxJSONValues {
					res.Flags.JSONValueCap = true
					return
				}
				if totalBytes >= limits.MaxJSONBytes {
					res.Flags.JSONByteCap = true
					return
				}
			}
		case string:
			addJSONValue(&res, x, &totalBytes, limits)
		case json.Number:
			addJSONValue(&res, x.String(), &totalBytes, limits)
		case bool:
			if x {
				addJSONValue(&res, "true", &totalBytes, limits)
			} else {
				addJSONValue(&res, "false", &totalBytes, limits)
			}
		case nil:
			addJSONValue(&res, "null", &totalBytes, limits)
		default:
			// floats shouldn't appear with UseNumber, but be safe.
			addJSONValue(&res, fmt.Sprintf("%v", x), &totalBytes, limits)
		}
	}
	walk(v, 0)
	return res
}

func addJSONValue(res *JSONResult, s string, totalBytes *int, limits Limits) bool {
	if len(res.Values) >= limits.MaxJSONValues {
		res.Flags.JSONValueCap = true
		return false
	}
	if *totalBytes+len(s) > limits.MaxJSONBytes {
		res.Flags.JSONByteCap = true
		return false
	}
	res.Values = append(res.Values, s)
	*totalBytes += len(s)
	return true
}

func mergeFlags(a, b Flags) Flags {
	return Flags{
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

// Truncate returns a safe, bounded evidence snippet.
func Truncate(s string, max int) string {
	if max <= 0 {
		max = MaxEvidenceLen
	}
	if len(s) <= max {
		return s
	}
	// Don't cut mid-rune.
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}
