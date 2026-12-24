package seal

import (
	"sync"
	"time"
)

const replayCeiling = 8192

type ReplayCache struct {
	ttl   time.Duration
	mu    sync.Mutex
	seen  map[[sessionSize]byte]time.Time
	sweep time.Time
}

func NewReplayCache(ttl time.Duration) *ReplayCache {
	if ttl <= 0 {
		ttl = time.Duration(2*epochWindow+1) * EpochSeconds * time.Second
	}
	return &ReplayCache{ttl: ttl, seen: make(map[[sessionSize]byte]time.Time), sweep: time.Now()}
}

func (c *ReplayCache) Check(session [sessionSize]byte, now time.Time) bool {
	if c == nil {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if at, ok := c.seen[session]; ok && now.Sub(at) < c.ttl {
		return false
	}
	if now.Sub(c.sweep) >= c.ttl/4 || len(c.seen) >= replayCeiling {
		for key, at := range c.seen {
			if now.Sub(at) >= c.ttl {
				delete(c.seen, key)
			}
		}
		c.sweep = now
		if len(c.seen) >= replayCeiling {
			var oldest time.Time
			var drop [sessionSize]byte
			for key, at := range c.seen {
				if oldest.IsZero() || at.Before(oldest) {
					oldest, drop = at, key
				}
			}
			if !oldest.IsZero() {
				delete(c.seen, drop)
			}
		}
	}
	c.seen[session] = now
	return true
}
