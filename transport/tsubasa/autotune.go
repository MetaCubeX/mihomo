package tsubasa

import "time"

const (
	prefixSettle  = 4 * time.Second
	prefixMeasure = 12 * time.Second
	prefixCheck   = 30 * time.Second
)

type prefixSample struct {
	total, lost uint64
}

func (s *session) prefixSample() (sample prefixSample) {
	for _, p := range s.paths {
		if p != nil {
			sample.total += p.tx.counted
			sample.lost += p.tx.missing
		}
	}
	return
}

func (p prefixSample) since(start prefixSample) prefixSample {
	if p.total < start.total || p.lost < start.lost {
		return prefixSample{} // the link or its paths changed during a sample
	}
	return prefixSample{p.total - start.total, p.lost - start.lost}
}

func (p prefixSample) better(other prefixSample) bool {
	if p.total == 0 || other.total == 0 {
		return false
	}
	a, b := float64(p.total), float64(other.total)
	return betterLoss(float64(p.lost)/a, a, float64(other.lost)/b, b)
}

// The prefix is a client setting across handshakes. First compare two
// settled samples, then check for an increase in loss before the next trial.
type prefixTrial struct {
	next, until time.Time
	base, best  prefixSample
	measuring   bool
}

// Queued datagrams and repairs can still contain a full symbol sized
// before a prefix change. Keep their original fit without changing the
// prefix used for new packets. MTU probes specify their exact wire size.
func (s *session) outgoingWire(frame []byte) *wire {
	w := s.wire
	if !w.client || s.config.Autotune <= 0 || w.caps&capShort == 0 {
		return w
	}
	mode := w.mode
	if frame[0]&frameTypeMask == frameProbe && len(frame) >= probeHeaderSize {
		if int(be.Uint16(frame[probeSizeOffset:])) == len(frame)+w.sealedOverhead() {
			mode = obfuscated
		} else {
			mode = tlsPrefix
		}
	} else if mode == tlsPrefix && len(frame) > s.payloadLimit() {
		mode = obfuscated
	}
	if mode == w.mode {
		return w
	}
	prev := *w
	prev.mode = mode
	return &prev
}

func (s *session) autotune(now, next time.Time) time.Time {
	if !s.wire.client || s.config.Autotune <= 0 {
		return next
	}
	t := &s.tune
	if t.next.IsZero() {
		t.next = s.epoch.Add(prefixSettle)
	}
	if now.Before(t.next) {
		return earlier(next, t.next)
	}
	preferred := s.config.mode()
	current := s.prefixSample()
	sample := current.since(t.base)
	mode := s.wire.mode
	switch {
	case !t.until.IsZero():
		if !now.Before(t.until) || t.best.better(sample) {
			mode = preferred
			*t = prefixTrial{next: now.Add(prefixSettle)}
		} else {
			t.base = current
			t.next = earlier(t.until, now.Add(prefixCheck))
		}
	case !t.measuring:
		t.measuring, t.base, t.next = true, current, now.Add(prefixMeasure)
	case mode == preferred:
		t.best, t.measuring, t.next = sample, false, now.Add(prefixSettle)
		mode = tlsPrefix
		if preferred == tlsPrefix {
			mode = obfuscated
		}
	default:
		if sample.better(t.best) {
			t.best = sample
		} else {
			mode = preferred
		}
		t.until = now.Add(s.config.Autotune)
		t.base, t.next = current, earlier(t.until, now.Add(prefixCheck))
	}
	if mode != s.wire.mode {
		s.inbox.mu.Lock()
		s.wire.mode = mode
		s.inbox.mu.Unlock()
		s.updateMTU()
	}
	return earlier(next, t.next)
}
