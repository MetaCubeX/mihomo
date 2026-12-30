package tsubasa

import (
	"time"

	"github.com/metacubex/randv2"
)

type rotation struct {
	at, until, latest time.Time
	requested         bool
	crossed           uint64
}

func (c Config) hopInterval() time.Duration {
	if c.Hop == 0 && c.Look == "quic" {
		return 15 * time.Minute
	}
	return max(0, c.Hop)
}

func (h *rotation) schedule(now time.Time, interval time.Duration) {
	h.until = time.Time{}
	if interval > 0 {
		h.at = now.Add(time.Duration(float64(interval) * (.7 + .6*randv2.Float64())))
	}
}

// Prefer a two-second lull, but do not put a busy connection off for
// longer than one further interval. A recent QUIC flow counts as a hop.
func (s *session) rotate(now, next time.Time) time.Time {
	plan := s.plan
	if plan == nil || plan.opening || plan.renew != nil || plan.gone || s.cal.running {
		return next
	}
	h := &plan.hop
	if h.requested {
		return next
	}
	if h.at.IsZero() || now.Before(h.at) {
		return earlier(next, h.at)
	}
	flows := s.wire.mode == quic && s.wire.peerCaps&capBack != 0 && now.Sub(s.epoch) < sessionLifetime
	every := s.config.hopInterval()
	if h.until.IsZero() {
		if plan.lastSent.IsZero() || flows && (s.activePaths == 0 || now.Sub(h.latest) < every/2) {
			h.schedule(now, every)
			return earlier(next, h.at)
		}
		h.until = now.Add(every)
		h.crossed = s.crossed
		h.at = earlier(now.Add(2*time.Second), h.until)
		return earlier(next, h.at)
	}
	if now.Before(h.until) && h.crossed != s.crossed {
		h.crossed = s.crossed
		h.at = earlier(now.Add(2*time.Second), h.until)
		return earlier(next, h.at)
	}
	if flows && now.Before(h.until) {
		s.pauseFlows(now, s.openPaths())
	} else {
		h.requested = true
	}
	h.schedule(now, every)
	return next
}
