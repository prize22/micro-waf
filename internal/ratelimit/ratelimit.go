package ratelimit

import (
	"math"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultMaxEntries caps buckets per route limiter to prevent
	// high-cardinality scanner memory exhaustion.
	DefaultMaxEntries = 10000

	// DefaultTTL evicts idle buckets.
	DefaultTTL = 10 * time.Minute

	// CleanupInterval bounds how often eviction runs.
	CleanupInterval = 1 * time.Minute
)

// KeyMode determines how the bucket key is derived.
type KeyMode struct {
	HeaderName string // empty => client_ip
}

// RouteLimiter is a per-route token-bucket limiter.
type RouteLimiter struct {
	mu         sync.Mutex
	rate       float64 // tokens per second
	burst      float64
	key        KeyMode
	buckets    map[string]*bucket
	maxEntries int
	ttl        time.Duration
	now        func() time.Time
	lastClean  time.Time
}

type bucket struct {
	tokens   float64
	last     time.Time
	lastSeen time.Time
}

// NewRouteLimiter creates a limiter. rps must be > 0; burst <= 0 defaults to ceil(rps).
func NewRouteLimiter(rps float64, burst int, key string) *RouteLimiter {
	if rps <= 0 {
		rps = 1
	}
	b := float64(burst)
	if b <= 0 {
		b = math.Ceil(rps)
	}
	km := KeyMode{}
	if strings.HasPrefix(strings.ToLower(key), "header:") {
		km.HeaderName = strings.TrimSpace(key[len("header:"):])
	}
	return &RouteLimiter{
		rate:       rps,
		burst:      b,
		key:        km,
		buckets:    make(map[string]*bucket),
		maxEntries: DefaultMaxEntries,
		ttl:        DefaultTTL,
		now:        time.Now,
	}
}

// Key derives the bucket key from request context.
func (rl *RouteLimiter) Key(headers http.Header, clientIP string) string {
	if rl.key.HeaderName != "" {
		v := strings.TrimSpace(headers.Get(rl.key.HeaderName))
		if v != "" {
			// bound key length to avoid memory abuse via huge header values
			if len(v) > 256 {
				v = v[:256]
			}
			return "hdr:" + strings.ToLower(rl.key.HeaderName) + ":" + v
		}
		// fallback to client IP
	}
	if clientIP == "" {
		clientIP = "unknown"
	}
	return "ip:" + clientIP
}

// Allow reports whether one token is available for key at now.
func (rl *RouteLimiter) Allow(key string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := rl.now()

	if now.Sub(rl.lastClean) >= CleanupInterval || len(rl.buckets) > rl.maxEntries {
		rl.cleanupLocked(now)
	}

	b, ok := rl.buckets[key]
	if !ok {
		// Enforce max entries after cleanup.
		if len(rl.buckets) >= rl.maxEntries {
			rl.evictOldestLocked()
		}
		b = &bucket{tokens: rl.burst, last: now, lastSeen: now}
		rl.buckets[key] = b
	}

	// refill
	elapsed := now.Sub(b.last).Seconds()
	if elapsed > 0 {
		b.tokens = math.Min(rl.burst, b.tokens+elapsed*rl.rate)
		b.last = now
	}
	b.lastSeen = now

	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

func (rl *RouteLimiter) cleanupLocked(now time.Time) {
	for k, b := range rl.buckets {
		if now.Sub(b.lastSeen) > rl.ttl {
			delete(rl.buckets, k)
		}
	}
	rl.lastClean = now
}

func (rl *RouteLimiter) evictOldestLocked() {
	// Evict oldest lastSeen; linear scan is fine at capped size.
	var oldestKey string
	var oldestTime time.Time
	first := true
	for k, b := range rl.buckets {
		if first || b.lastSeen.Before(oldestTime) {
			first = false
			oldestKey = k
			oldestTime = b.lastSeen
		}
	}
	if !first {
		delete(rl.buckets, oldestKey)
	}
}

// Stats returns current bucket count (for tests/observability).
func (rl *RouteLimiter) Stats() int {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	return len(rl.buckets)
}

// SetNowForTest overrides time source (tests only).
func (rl *RouteLimiter) SetNowForTest(fn func() time.Time) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rl.now = fn
}
