package tsubasa

import (
	"net/netip"
	"sync"
	"time"
)

// Each credential keeps independent measurements. Prefer this address,
// then a successively more conservative estimate from its network.
type pathMemory struct {
	mu    sync.Mutex
	paths map[netip.Prefix]rateHint
}

type rateHint struct {
	at                        time.Time
	bandwidth, loss, observed float64
	trip                      time.Duration
	more                      bool // the previous path had not reached its capacity
}

func (q *pathQuality) retained() rateHint {
	h := rateHint{bandwidth: q.rate.bandwidth, trip: q.roundTrip.value(), observed: q.all.loss(), more: !q.rate.filled}
	if q.rate.lossKnown {
		h.loss = q.rate.lowLoss
	}
	return h
}

func networkKeys(ip netip.Addr) [3]netip.Prefix {
	ip = ip.Unmap()
	widths := [3]int{128, 48, 32}
	if ip.Is4() {
		widths = [3]int{32, 24, 16}
	}
	var keys [3]netip.Prefix
	for i, n := range widths {
		keys[i] = netip.PrefixFrom(ip, n).Masked()
	}
	return keys
}

func (m *pathMemory) remember(ip netip.Addr, h rateHint) {
	if !ip.IsValid() || h.bandwidth <= 0 || h.trip <= 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.paths == nil {
		m.paths = make(map[netip.Prefix]rateHint)
	}
	for _, key := range networkKeys(ip) {
		old, ok := m.paths[key]
		if old.at.After(h.at) {
			continue
		}
		if !ok && len(m.paths) >= 3*4096 {
			for k := range m.paths {
				delete(m.paths, k)
				break
			}
		}
		m.paths[key] = h
	}
}

func (m *pathMemory) lookup(ip netip.Addr, now time.Time) *rateResume {
	if !ip.IsValid() {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, key := range networkKeys(ip) {
		if h, ok := m.paths[key]; ok && now.Sub(h.at) <= time.Hour {
			h.bandwidth /= float64(int(1) << i)
			return &rateResume{key: key, hint: h}
		}
	}
	return nil
}

func (m *pathMemory) forget(r *rateResume) {
	m.mu.Lock()
	if h, ok := m.paths[r.key]; ok && !h.at.After(r.hint.at) {
		delete(m.paths, r.key)
	}
	m.mu.Unlock()
}

// The source of a stream connection stays fixed across rebinding and link
// replacement. New connections can consult the last full measurement without
// taking the sending session's lock.
type streamMeasurement struct {
	from netip.Addr
	mu   sync.Mutex
	last rateHint
}

func (m *mux) measureRate(now time.Time, selected *lane) {
	if m.server == nil {
		return
	}
	v := &m.measured
	v.mu.Lock()
	defer v.mu.Unlock()
	if l := m.main; l != nil && l.tx.rate.filled {
		v.last = l.tx.retained()
		if selected == nil {
			selected = l
		}
		v.last.observed = selected.losses.rate
	} else if v.last.at.IsZero() && v.last.bandwidth > 0 {
		// The next path has not filled yet. Age the old estimate from
		// the switch, even if this connection remains open for hours.
		v.last.at = now
	}
}

func (m *mux) saveRate(now time.Time) {
	if m.server == nil {
		return
	}
	v := &m.measured
	v.mu.Lock()
	h := v.last
	v.mu.Unlock()
	if h.at.IsZero() {
		h.at = now
	}
	m.identity.memory.remember(v.from, h)
}

func (s *Server) resumeRate(identity *credentials, ip netip.Addr, now time.Time) *rateResume {
	if !ip.IsValid() {
		return nil
	}
	network := networkKeys(ip)[2]
	s.mu.RLock()
	var open []*mux
	for _, m := range s.streams {
		if m.identity == identity && network.Contains(m.measured.from) {
			open = append(open, m)
		}
	}
	s.mu.RUnlock()
	for _, m := range open {
		m.saveRate(now)
	}
	return identity.memory.lookup(ip, now)
}

type resumeStage byte

const (
	resumeWaiting resumeStage = iota
	resumeSending
	resumeChecking
	resumeAccepted
	resumeRejected
	resumeSkipped
)

// Only the first RTT of a restart is sent at half the previous rate. Its
// bytes are counted separately so a loss or delay spike can undo the jump.
type rateResume struct {
	key            netip.Prefix
	hint           rateHint
	stage          resumeStage
	started, until time.Time
	longest        time.Duration
	sent           float64
	received, lost float64
}

func (r *pathRate) resuming() bool {
	return r.resume != nil && (r.resume.stage == resumeSending || r.resume.stage == resumeChecking)
}

func (r *pathRate) resumeLimit() float64 {
	if c := r.resume; c != nil && c.stage == resumeAccepted && !c.hint.more {
		return c.hint.bandwidth
	}
	return 0
}

func (r *pathRate) checkResume(now time.Time, waiting int) {
	c := r.resume
	if c == nil {
		return
	}
	switch c.stage {
	case resumeWaiting:
		if r.minimum <= 0 || waiting <= r.initial() {
			return
		}
		if r.minimum < c.hint.trip/2 || r.minimum > 2*c.hint.trip ||
			c.hint.more && c.hint.bandwidth/2*r.minimum.Seconds() < float64(r.initial()) {
			c.stage = resumeSkipped
			return
		}
		r.add(c.hint.bandwidth / 2)
		if c.hint.loss > 0 && !r.lossKnown {
			r.lowLoss, r.lossKnown = c.hint.loss, true
			r.history[0] = delivery{sent: 65536, received: (1 - c.hint.loss) * 65536}
		}
		r.mode, r.gain, r.windowGain = startup, 1, 2
		c.stage, c.started, c.until = resumeSending, now, now.Add(r.minimum)
	case resumeSending:
		if c.sent == 0 {
			c.started, c.until = now, now.Add(r.minimum)
		} else if !now.Before(c.until) {
			c.stage = resumeChecking
			r.validateResume()
		}
	}
}

func (r *pathRate) validateResume() {
	c := r.resume
	seen := c.received + c.lost
	if c.stage != resumeChecking || seen == 0 || seen < c.sent-.5 {
		return
	}
	usual := max(c.hint.loss, c.hint.observed)
	maxLoss := usual + max(.05, usual/2)
	// Compare delivered bytes directly. Rounding in total - total*share
	// can put a sample exactly at the loss limit just over it.
	if c.received < seen*(1-maxLoss) || c.longest > r.minimum*3/2+10*time.Millisecond {
		r.retreat(c.received / 2 / max(c.until.Sub(c.started), r.minimum).Seconds())
		return
	}
	c.stage = resumeAccepted
	r.start()
	r.peak, r.flat, r.queued = 0, 0, 0
}

func (r *pathRate) retreat(rate float64) {
	r.resume.stage = resumeRejected
	r.reset(rate)
	r.start()
	r.filled, r.peak, r.flat, r.queued = false, 0, 0, 0
}
