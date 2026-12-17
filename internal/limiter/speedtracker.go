package limiter

import (
	"sync"
	"sync/atomic"

	"golang.org/x/time/rate"
)

// SpeedTrackerLogCallback is called when bucket updates occur.
type SpeedTrackerLogCallback func(msg string)

// SpeedTracker manages per-user token-bucket rate limiters.
// It does NOT wrap connections itself — instead, ConnTracker consults it
// via GetLimiter to embed rate limiting in the same tracked connection
// wrapper that does byte counting.
type SpeedTracker struct {
	limiter *Limiter
	mu      sync.RWMutex
	buckets map[int]*rate.Limiter // userID → shared rate limiter
	uuidMap map[string]int        // UUID → userID

	// Fast-path: when no users have a speed limit, GetLimiter returns nil
	// immediately without any map lookup.
	hasLimits atomic.Bool

	// Optional callback for logging
	logFunc SpeedTrackerLogCallback
}

// NewSpeedTracker creates a bucket manager for per-user bandwidth throttling.
func NewSpeedTracker(l *Limiter) *SpeedTracker {
	return &SpeedTracker{
		limiter: l,
		buckets: make(map[int]*rate.Limiter),
		uuidMap: make(map[string]int),
	}
}

// SetLogCallback sets the logging callback.
func (t *SpeedTracker) SetLogCallback(f SpeedTrackerLogCallback) {
	t.mu.Lock()
	t.logFunc = f
	t.mu.Unlock()
}

// UpdateBuckets updates the UUID→userID mapping and syncs existing limiters.
func (t *SpeedTracker) UpdateBuckets() {
	t.mu.Lock()
	t.limiter.mu.RLock()
	current := t.limiter.users
	t.limiter.mu.RUnlock()

	limited := 0
	for _, u := range current {
		if u.SpeedLimit > 0 && u.UUID != "" {
			limited++
		}
	}
	index := make(map[string]int, limited)
	if limited > 0 {
		for id, u := range current {
			if u.SpeedLimit > 0 && u.UUID != "" {
				index[u.UUID] = id
			}
		}
	}
	for id, lim := range t.buckets {
		u, ok := current[id]
		if !ok || u.SpeedLimit <= 0 || u.UUID == "" {
			delete(t.buckets, id)
			continue
		}
		bytesPerSec := u.SpeedLimit * 1_000_000 / 8
		if lim.Limit() != rate.Limit(bytesPerSec) {
			lim.SetLimit(rate.Limit(bytesPerSec))
		}
		if burst := max(bytesPerSec, 64*1024); lim.Burst() != burst {
			lim.SetBurst(burst)
		}
	}
	t.uuidMap = index
	t.hasLimits.Store(len(t.buckets) > 0)
	logFunc := t.logFunc
	t.mu.Unlock()
	if logFunc != nil {
		logFunc("buckets updated")
	}
}

// GetLimiter returns the rate limiter for the given user UUID, or nil if
// no limit applies. Creates limiter on-demand if not exists.
// Thread-safe.
func (t *SpeedTracker) GetLimiter(user string) *rate.Limiter {
	t.mu.RLock()
	uid, exists := t.uuidMap[user]
	if !exists {
		t.mu.RUnlock()
		return nil
	}
	if lim, ok := t.buckets[uid]; ok {
		t.mu.RUnlock()
		return lim
	}
	t.mu.RUnlock()

	// A refresh may have replaced the UUID mapping while upgrading the lock.
	t.mu.Lock()
	defer t.mu.Unlock()
	uid, exists = t.uuidMap[user]
	if !exists {
		return nil
	}
	if existing, ok := t.buckets[uid]; ok {
		return existing
	}
	t.limiter.mu.RLock()
	u := t.limiter.users[uid]
	t.limiter.mu.RUnlock()
	if u.UUID != user || u.SpeedLimit <= 0 {
		return nil
	}
	bytesPerSec := u.SpeedLimit * 1_000_000 / 8
	lim := rate.NewLimiter(rate.Limit(bytesPerSec), max(bytesPerSec, 64*1024))
	t.buckets[uid] = lim
	t.hasLimits.Store(true)
	return lim
}

// HasLimits returns true if any user currently has a speed limit configured.
func (t *SpeedTracker) HasLimits() bool {
	return t.hasLimits.Load()
}

// LimitedUserCount returns the number of users with active speed limits.
func (t *SpeedTracker) LimitedUserCount() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.buckets)
}
