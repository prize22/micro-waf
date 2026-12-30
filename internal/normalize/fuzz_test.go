package normalize

import "testing"

func FuzzNormalizeQuery(f *testing.F) {
	seeds := []string{"", "q=hello+world", "a=1%20two&b=%zz&c=UNION+SELECT+1", "%2e%2e%2f", "a=1;b=2", "name=admin%27--"}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		_, _, _ = DecodeQueryIterative(s, DefaultMaxDecodeRounds)
	})
}

func FuzzNormalizePath(f *testing.F) {
	seeds := []string{"/", "/../etc/passwd", "/%2e%2e/%2e%2e/etc/passwd", "/c++/docs", "/a%zz/%2e%2e", "\\\\..\\\\"}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		_ = NormalizePath(s, DefaultLimits())
	})
}

func FuzzJSONExtract(f *testing.F) {
	seeds := []string{`{"a":"b"}`, `[1,2,3]`, `{"nested":{"k":"v"}}`, `not json`, `{"q":"UNION SELECT"}`}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		_ = ExtractJSONValues(b, DefaultLimits())
	})
}
