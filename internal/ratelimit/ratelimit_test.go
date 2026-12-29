package ratelimit

import (
	"net/http"
	"testing"
	"time"
)

func TestRouteLimiterBasic(t *testing.T) {
	rl := NewRouteLimiter(1, 2, "client_ip") // 1 rps, burst 2
	now := time.Unix(100, 0)
	rl.SetNowForTest(func() time.Time { return now })

	if !rl.Allow("ip:1.2.3.4") {
		t.Fatal("1st should pass")
	}
	if !rl.Allow("ip:1.2.3.4") {
		t.Fatal("2nd should pass")
	}
	if rl.Allow("ip:1.2.3.4") {
		t.Fatal("3rd should be limited")
	}
	// refill after 1s
	now = now.Add(time.Second)
	if !rl.Allow("ip:1.2.3.4") {
		t.Fatal("after refill should pass")
	}
}

func TestRouteLimiterHeaderKeyFallback(t *testing.T) {
	rl := NewRouteLimiter(10, 1, "header:X-Api-Key")
	now := time.Unix(100, 0)
	rl.SetNowForTest(func() time.Time { return now })
	h := http.Header{}
	h.Set("X-Api-Key", "abc")
	k1 := rl.Key(h, "1.2.3.4")
	if k1 != "hdr:x-api-key:abc" {
		t.Fatalf("key=%q", k1)
	}
	// missing header falls back to client ip
	h2 := http.Header{}
	k2 := rl.Key(h2, "1.2.3.4")
	if k2 != "ip:1.2.3.4" {
		t.Fatalf("key=%q", k2)
	}
}

func TestRouteLimiterEviction(t *testing.T) {
	rl := NewRouteLimiter(100, 100, "client_ip")
	rl.maxEntries = 2
	now := time.Unix(100, 0)
	rl.SetNowForTest(func() time.Time { return now })
	rl.Allow("ip:1")
	rl.Allow("ip:2")
	now = now.Add(time.Second)
	rl.Allow("ip:3") // should evict oldest (ip:1)
	if rl.Stats() > 2 {
		t.Fatalf("stats=%d", rl.Stats())
	}
}
