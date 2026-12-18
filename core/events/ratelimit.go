package events

import (
	"math"
	"sync/atomic"
	"time"
)

// DefaultRateLimitInterval is the default hot-path log throttling window (07 §0).
const DefaultRateLimitInterval = 10 * time.Second

// RateLimiter throttles repetitive hot-path logs (e.g. packet drops or DoS floods)
// and aggregates how many events were suppressed since the previous emission.
type RateLimiter struct {
	intervalNano int64
	lastNano     atomic.Int64
	suppressed   atomic.Uint64
}

// NewRateLimiter creates a lock-free RateLimiter allowing at most one emission per interval.
// A non-positive interval disables throttling (every call emits).
func NewRateLimiter(interval time.Duration) *RateLimiter {
	rl := &RateLimiter{
		intervalNano: interval.Nanoseconds(),
	}
	rl.lastNano.Store(math.MinInt64)
	return rl
}

// Allow reports whether a log event at now should be emitted.
// When emit is true, suppressed contains the number of events suppressed since the prior emission.
func (r *RateLimiter) Allow(now time.Time) (emit bool, suppressed uint64) {
	if r == nil || r.intervalNano <= 0 {
		return true, 0
	}
	if now.IsZero() {
		now = time.Now()
	}
	nowNano := now.UnixNano()

	for {
		last := r.lastNano.Load()
		if last != math.MinInt64 && nowNano >= last && uint64(nowNano-last) < uint64(r.intervalNano) {
			r.suppressed.Add(1)
			return false, 0
		}
		if r.lastNano.CompareAndSwap(last, nowNano) {
			return true, r.suppressed.Swap(0)
		}
	}
}
