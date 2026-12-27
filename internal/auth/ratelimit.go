package auth

import (
	"sync"
	"time"

	"golang.org/x/time/rate"
)

type limiterEntry struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

// RateLimiter enforces an in-memory per-user token-bucket rate limit.
type RateLimiter struct {
	limit rate.Limit
	burst int

	mu      sync.Mutex
	entries map[string]*limiterEntry
	lastGC  time.Time
}

// NewRateLimiter creates a per-user token-bucket limiter allowing perMinute requests
// per minute with the specified burst capacity.
func NewRateLimiter(perMinute int, burst int) *RateLimiter {
	if perMinute <= 0 {
		perMinute = 10
	}
	if burst <= 0 {
		burst = perMinute
	}
	return &RateLimiter{
		limit:   rate.Every(time.Minute / time.Duration(perMinute)),
		burst:   burst,
		entries: make(map[string]*limiterEntry),
		lastGC:  time.Now(),
	}
}

// Allow reports whether a request for userID may proceed at the current time.
func (rl *RateLimiter) Allow(userID string) bool {
	now := time.Now()

	rl.mu.Lock()
	defer rl.mu.Unlock()

	// Periodically evict idle limiters to bound memory usage.
	if now.Sub(rl.lastGC) > 10*time.Minute {
		for id, entry := range rl.entries {
			if now.Sub(entry.lastSeen) > 30*time.Minute {
				delete(rl.entries, id)
			}
		}
		rl.lastGC = now
	}

	entry, ok := rl.entries[userID]
	if !ok {
		entry = &limiterEntry{
			limiter: rate.NewLimiter(rl.limit, rl.burst),
		}
		rl.entries[userID] = entry
	}
	entry.lastSeen = now
	return entry.limiter.AllowN(now, 1)
}
