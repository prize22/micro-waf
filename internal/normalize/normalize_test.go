package normalize

import (
	"strings"
	"testing"
)

func TestDecodeIterativeBasic(t *testing.T) {
	got, flags, rounds := DecodeIterative("hello%20world", 3)
	if got != "hello world" {
		t.Fatalf("got %q", got)
	}
	if flags.OverEncoded || flags.InvalidEncoding || flags.DecodeLoop {
		t.Fatalf("unexpected flags: %+v", flags)
	}
	if rounds != 1 {
		t.Fatalf("rounds=%d", rounds)
	}
}

func TestDecodeIterativeDouble(t *testing.T) {
	// %252e%252e%252f => %2e%2e%2f => ../
	got, flags, _ := DecodeIterative("%252e%252e%252f", 5)
	if got != "../" {
		t.Fatalf("got %q", got)
	}
	if flags.OverEncoded {
		t.Fatalf("should be fully decoded within bounds: %+v", flags)
	}
}

func TestDecodeIterativeTripleOverEncoded(t *testing.T) {
	// triple-encoded: needs 3 rounds; with max 2 it's over-encoded
	enc := "%25252E" // %252E -> %2E -> .
	got, flags, _ := DecodeIterative(enc, 2)
	if !flags.OverEncoded {
		t.Fatalf("expected over_encoded flag, got %+v value=%q", flags, got)
	}
}

func TestDecodeIterativeInvalid(t *testing.T) {
	got, flags, _ := DecodeIterative("%zz", 3)
	if got != "%zz" {
		t.Fatalf("got %q", got)
	}
	if !flags.InvalidEncoding {
		t.Fatalf("expected invalid_encoding: %+v", flags)
	}
}

func TestDecodeIterativeNullByte(t *testing.T) {
	got, flags, _ := DecodeIterative("/foo%00bar", 3)
	if !flags.NullByte || !flags.ControlChars {
		t.Fatalf("expected null/control flags: %+v", flags)
	}
	if got != "/foo\x00bar" {
		t.Fatalf("got %q", got)
	}
}

func TestNormalizePathTraversal(t *testing.T) {
	res := NormalizePath("/a/b/../c", DefaultLimits())
	if res.Normalized != "/a/c" {
		t.Fatalf("normalized=%q", res.Normalized)
	}
	if !res.Flags.DotSegment {
		t.Fatalf("expected dot_segment flag: %+v", res.Flags)
	}
}

func TestNormalizePathTraversalAboveRoot(t *testing.T) {
	res := NormalizePath("/../../etc/passwd", DefaultLimits())
	if res.Normalized != "/etc/passwd" {
		t.Fatalf("normalized=%q", res.Normalized)
	}
	if !res.Flags.Traversal {
		t.Fatalf("expected traversal flag: %+v", res.Flags)
	}
}

func TestNormalizePathBackslashAndDoubleSlash(t *testing.T) {
	res := NormalizePath("/foo\\\\bar//baz", DefaultLimits())
	if res.Normalized != "/foo/bar/baz" {
		t.Fatalf("normalized=%q", res.Normalized)
	}
	if !res.Flags.Backslash || !res.Flags.DoubleSlash {
		t.Fatalf("flags=%+v", res.Flags)
	}
}

func TestNormalizePathEncodedTraversal(t *testing.T) {
	res := NormalizePath("/api/%2e%2e/%2e%2e/admin", DefaultLimits())
	if res.Normalized != "/admin" {
		t.Fatalf("normalized=%q", res.Normalized)
	}
	if !res.Flags.Traversal {
		t.Fatalf("expected traversal: %+v", res.Flags)
	}
}

func TestNormalizePathDoubleEncodedTraversal(t *testing.T) {
	res := NormalizePath("/%252e%252e/%252e%252e/etc/passwd", DefaultLimits())
	if res.Normalized != "/etc/passwd" {
		t.Fatalf("normalized=%q", res.Normalized)
	}
	if !res.Flags.Traversal {
		t.Fatalf("expected traversal: %+v", res.Flags)
	}
}

func TestNormalizePathEmpty(t *testing.T) {
	res := NormalizePath("", DefaultLimits())
	if res.Normalized != "/" {
		t.Fatalf("normalized=%q", res.Normalized)
	}
}

func TestNormalizeText(t *testing.T) {
	r := NormalizeText("  Hello\tWORLD \x01 ")
	if r.Normalized != "hello world" {
		t.Fatalf("normalized=%q", r.Normalized)
	}
	if !r.Flags.ControlChars {
		t.Fatalf("expected control char flag")
	}
}

func TestExtractJSONValues(t *testing.T) {
	body := []byte(`{"user":"admin","id":1,"ok":true,"nested":{"q":"a'b OR 1=1"},"arr":["x","y"]}`)
	res := ExtractJSONValues(body, DefaultLimits())
	if res.Flags.JSONParseError {
		t.Fatalf("unexpected parse error")
	}
	joined := strings.Join(res.Values, "|")
	for _, want := range []string{"admin", "1", "true", "a'b OR 1=1", "x", "y", "user", "nested", "q"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q in %v", want, res.Values)
		}
	}
}

func TestExtractJSONValuesDepthCap(t *testing.T) {
	// deeply nested
	body := []byte(`{"a":{"b":{"c":{"d":{"e":"deep"}}}}}`)
	res := ExtractJSONValues(body, Limits{MaxJSONDepth: 2, MaxJSONValues: 100, MaxJSONBytes: 1024})
	if !res.Flags.JSONDepthExceeded {
		t.Fatalf("expected depth exceeded: %+v values=%v", res.Flags, res.Values)
	}
}

func TestExtractJSONValuesValueCap(t *testing.T) {
	body := []byte(`{"a":"1","b":"2","c":"3","d":"4"}`)
	res := ExtractJSONValues(body, Limits{MaxJSONDepth: 10, MaxJSONValues: 2, MaxJSONBytes: 1024})
	if !res.Flags.JSONValueCap {
		t.Fatalf("expected value cap: %+v values=%v", res.Flags, res.Values)
	}
	if len(res.Values) > 2 {
		t.Fatalf("values not capped: %v", res.Values)
	}
}

func TestExtractJSONValuesInvalid(t *testing.T) {
	res := ExtractJSONValues([]byte(`{not json`), DefaultLimits())
	if !res.Flags.JSONParseError {
		t.Fatalf("expected parse error")
	}
}

func TestDecodeQueryIterative_PlusAsSpace(t *testing.T) {
	got, flags, _ := DecodeQueryIterative("q=UNION+SELECT+password", 3)
	if got != "q=UNION SELECT password" {
		t.Fatalf("got %q", got)
	}
	if flags.InvalidEncoding || flags.ControlChars {
		t.Fatalf("unexpected flags: %+v", flags)
	}
}

func TestDecodeQueryIterative_MalformedPercentIsolated(t *testing.T) {
	got, flags, _ := DecodeQueryIterative("good=1%20two&bad=%zz&evil=UNION+SELECT+1", 3)
	// valid escapes decode, malformed one is preserved literally, rest still decoded
	if !strings.Contains(got, "good=1 two") {
		t.Fatalf("valid decode aborted: %q", got)
	}
	if !strings.Contains(got, "%zz") {
		t.Fatalf("malformed escape not preserved: %q", got)
	}
	if !flags.InvalidEncoding {
		t.Fatalf("expected invalid_encoding flag: %+v", flags)
	}
}

func TestDecodeIterative_PathPlusNotSpace(t *testing.T) {
	got, _, _ := DecodeIterative("/c++/docs", 3)
	if got != "/c++/docs" {
		t.Fatalf("path '+' must not decode to space: %q", got)
	}
}

func TestNormalizePath_DecodedViewPreservesTraversal(t *testing.T) {
	res := NormalizePath("/safe/%2e%2e/%2e%2e/etc/passwd", DefaultLimits())
	if res.Normalized != "/etc/passwd" {
		t.Fatalf("normalized=%q", res.Normalized)
	}
	if res.Decoded != "/safe/../../etc/passwd" {
		t.Fatalf("decoded=%q want /safe/../../etc/passwd", res.Decoded)
	}
	if !res.Flags.InvalidEncoding && !res.Flags.ControlChars {
		// no flags expected here, just structure check
		_ = res
	}
}

func TestNormalizePath_MalformedPercentDoesNotAbortDecode(t *testing.T) {
	res := NormalizePath("/a%zz/%2e%2e/etc/passwd", DefaultLimits())
	if !res.Flags.InvalidEncoding {
		t.Fatalf("expected invalid_encoding flag: %+v", res.Flags)
	}
	if !strings.Contains(res.Decoded, "%zz") {
		t.Fatalf("decoded=%q; malformed escape should be preserved", res.Decoded)
	}
}
