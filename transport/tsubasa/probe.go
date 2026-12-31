package tsubasa

import (
	"math"
	"math/bits"
	"time"

	"github.com/metacubex/randv2"
)

type pathProbe struct {
	reportedAt, dueFrom, waiting, askedAt time.Time
	bytes                                 uint64
	asked, need, doubt                    int
	wait                                  time.Duration
}

func (a *pathProbe) deadline() time.Time { return a.askedAt.Add(a.wait) }

// Wait for the last probe in the train. Once the path is marked dead,
// only a peer report can revive it.
func (p *udpPath) checkDead(now time.Time) bool {
	a := &p.probing
	if !p.dead && a.asked >= max(1, a.need) {
		p.dead = !now.Before(a.deadline())
	}
	return p.dead
}

// Model the two directions separately. A path can be reliable in only one.
type direction struct {
	samples, lost     float64
	others, otherLoss float64
}

func (d *direction) add(own bool, v delivery) {
	// A reordered packet can make this path's received delta larger
	// than its sent delta. It cannot offset a loss on another path.
	lost := v.sent * v.loss()
	if own {
		d.samples, d.lost = v.sent, lost
	} else {
		d.others += v.sent
		d.otherLoss += lost
	}
}

func (d direction) probability() float64 {
	// Start with one failure and one success. Treat the estimate from
	// sibling paths as two more observations on this path. Never infer
	// less than one loss across the combined sample.
	const prior = 2
	weight := d.samples + prior
	losses := d.lost + prior*(d.otherLoss+1)/(d.others+prior)
	return max(losses/weight, 1/(d.samples+d.others+prior))
}

// Number of independent misses needed to drive p^n down to the threshold.
func attemptsForLoss(p, threshold float64) int {
	return max(1, int(math.Ceil(math.Log(threshold)/math.Log(p))))
}

func questions(out, in direction, threshold float64) int {
	miss := 1 - (1-out.probability())*(1-in.probability())
	return attemptsForLoss(min(miss, .75), threshold)
}

func (s *session) answerWait(p *udpPath) time.Duration {
	wait := s.declarationDelay()
	if p.tx.rtt > 0 {
		wait = p.tx.rtt + 4*p.tx.deviation
	}
	if !p.tx.measured {
		wait = min(wait, time.Second)
	}
	return max(wait, 20*time.Millisecond)
}

// Freeze the verdict and timeout when the first question goes out. Sending
// more traffic into an outage must not move the deadline.
func (s *session) asked(p *udpPath, now time.Time) {
	a := &p.probing
	if a.asked == 0 {
		out, in := s.directions(p)
		a.need = questions(out, in, 1e-6)
		if !s.lastRead.IsZero() && now.Round(0).Sub(s.lastRead.Round(0)) > time.Minute {
			a.need = min(2, a.need)
		}
		// The authenticated handshake delivered at least two packets each way.
		out.samples += 2
		in.samples += 2
		a.doubt = questions(out, in, 1e-2)
		a.wait = s.answerWait(p)
		if !p.tx.measured {
			a.wait = min(a.wait, 250*time.Millisecond)
		}
	}
	a.asked++
	a.askedAt = now
	s.reschedule()
}

func (s *session) directions(p *udpPath) (out, in direction) {
	for _, q := range s.paths {
		if q != nil {
			out.add(p == q, q.tx.all)
			in.add(p == q, q.rx.loss.delivery)
		}
	}
	return
}

func worthReporting(since, every time.Duration, bytes uint64) bool {
	return every > 0 && since >= every && (bytes >= 3200 || since >= reportEvery)
}

func (s *session) noteSend(p *udpPath, now time.Time, size int, question bool) {
	s.sent++
	a := &p.probing
	a.bytes += uint64(size)
	if a.dueFrom.IsZero() && worthReporting(now.Sub(a.reportedAt), s.wantReports, a.bytes) {
		a.dueFrom = now
		s.reschedule()
	}
	if a.waiting.IsZero() || now.Sub(p.lastWrite) > busyFor {
		a.waiting = now
	}
	p.lastWrite = now
	if question {
		s.asked(p, now)
	}
}

func (s *session) traffic(now time.Time) {
	s.crossed++
	if now.Sub(s.lastTraffic) >= busyFor {
		s.restEnd = now
		if s.server != nil {
			s.checkBindings(now)
		}
		s.pathChanged()
	}
	s.lastTraffic = now
	if s.probeAt != 0 && s.crossed >= s.probeAt {
		s.probeAt = 0
		s.reschedule()
	}
}

// After idle only one NAT binding may still be open. The responder avoids
// the others until a fresh packet reaches it on each one.
func (s *session) checkBindings(now time.Time) {
	const bindingIdle = 20 * time.Second
	var latest time.Time
	var idle uint16
	for id, p := range s.paths {
		if p == nil || p.rx.highestAt.IsZero() {
			continue
		}
		at := p.rx.highestAt
		if at.After(latest) {
			latest, s.held = at, byte(id)
		}
		if now.Sub(at) > bindingIdle {
			idle |= 1 << id
		}
	}

	// Bindings last seen in the same burst as the newest one stay usable,
	// even when the whole session was idle.
	s.doubt = idle
	for idle != 0 {
		id := bits.TrailingZeros16(idle)
		idle &= idle - 1
		if latest.Sub(s.paths[id].rx.highestAt) <= busyFor {
			s.doubt &^= 1 << id
		}
	}
}

func (s *session) probe(p *udpPath) {
	if !p.probeQueued {
		p.probeQueued = s.emitOn(p, []byte{frameKeepalive | flagWantReport})
	}
}

// True if the latest timed question on any path is unlikely to have been
// lost by chance, and nothing sent since then has arrived by another path.
func (s *session) unanswered(now time.Time, early bool) time.Time {
	var since time.Time
	for _, p := range s.paths {
		if p == nil {
			continue
		}
		a := &p.probing
		n, need := a.asked, a.need
		if early {
			need = min(need, a.doubt)
		}
		if now.Before(a.deadline()) {
			n--
		}
		if n >= max(2, need) && a.waiting.After(s.arrived) && now.Sub(a.waiting) >= 300*time.Millisecond {
			if since.IsZero() || a.waiting.Before(since) {
				since = a.waiting
			}
		}
	}
	return since
}

func (s *session) silent(now time.Time) bool {
	quicLink := s.wire.mode == quic && s.plan != nil
	if quicLink && !s.unanswered(now, false).IsZero() {
		return true
	}
	failed, stalled := false, false
	for id, p := range s.paths {
		if p == nil {
			continue
		}
		// A blocked writer cannot send the next probe. Allow a replacement
		// handshake after a full activity interval with no queue progress.
		// If the writer catches up, the original link can still win.
		if s.stalled&(1<<id) != 0 && now.Sub(p.writes.waiting) >= busyFor {
			stalled = true
		} else if p.dead || p.mute {
			failed = true
		} else if s.stalled != 0 {
			if p.canSend() {
				return false
			}
		} else if id == 0 || p.rx.packets != 0 {
			return false
		}
	}
	return stalled || failed && !quicLink
}

func earlier(a, b time.Time) time.Time {
	if !b.IsZero() && b.Before(a) {
		return b
	}
	return a
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func (s *session) questionAt(p *udpPath, busy, rest bool) time.Time {
	a := &p.probing
	switch {
	case p.dead:
		if rest {
			return time.Time{}
		}
		backoff := 0
		if !busy {
			backoff = min(max(a.asked-a.need, 0), 5)
		}
		return a.askedAt.Add((time.Second << backoff) - 3*time.Millisecond)
	case a.asked > 0:
		return a.deadline()
	case !a.dueFrom.IsZero():
		return a.dueFrom.Add(s.wantReports + s.answerWait(p))
	default:
		return time.Time{}
	}
}

// A sampling keepalive does not ask for a reply. Once the path is measured,
// allow at most one per four application packets crossing the session.
func (s *session) samplePath(p *udpPath, now, next time.Time, busy bool) time.Time {
	last, every, worth := p.lastWrite, 100*time.Millisecond, uint64(4)
	switch {
	case !busy:
		every, worth = 5*time.Second, 0
	case last.Before(s.restEnd):
		last, every, worth = s.restEnd, 10*time.Millisecond, 0
	case s.limit > 0 && !p.judged:
		every, worth = 10*time.Millisecond, 0
	case p.tx.all.sent < joinSamples:
		every = 10 * time.Millisecond
	}
	if p.draw == 0 {
		p.draw = .5 + randv2.Float64()
	}
	due := last.Add(time.Duration(p.draw * float64(every)))
	if now.Before(due) {
		return earlier(next, due)
	}
	if s.crossed-p.crossed < worth {
		if s.probeAt == 0 || p.crossed+worth < s.probeAt {
			s.probeAt = p.crossed + worth
		}
		return next
	}
	frame := make([]byte, 1+randv2.IntN(8))
	frame[0] = frameKeepalive
	if !s.emitOn(p, frame) {
		return earlier(next, now.Add(time.Millisecond))
	}
	p.probeQueued = true
	p.draw, p.crossed = .5+randv2.Float64(), s.crossed
	return earlier(next, now.Add(time.Duration(p.draw*float64(every))))
}

func (s *session) keepOpen(now, next time.Time) time.Time {
	if s.mayRest() || s.config.KeepAlive < 0 {
		return next
	}
	if s.keepEvery == 0 {
		interval := s.config.KeepAlive
		if interval == 0 {
			interval = keepAlive
		}
		s.keepEvery = max(time.Millisecond, time.Duration(float64(interval)*(.7+.6*randv2.Float64())))
		if s.wire.mode == quic && interval >= keepAlive {
			s.keepEvery = 27 * time.Second
		}
	}
	every := s.keepEvery
	var latest time.Time
	for _, p := range s.paths {
		if p != nil && p.lastData.After(latest) {
			latest = p.lastData
		}
	}
	var candidates uint16
	var recent *udpPath
	for i, p := range s.paths {
		if p != nil && !p.dead && !p.lastData.IsZero() && latest.Sub(p.lastData) < busyFor {
			candidates |= 1 << i
			if recent == nil || p.lastWrite.After(recent.lastWrite) {
				recent = p
			}
		}
	}
	if recent == nil {
		if now.Sub(s.lastKeep) < every {
			return earlier(next, s.lastKeep.Add(every))
		}
		recent = s.pickPath()
		if recent == nil {
			return next
		}
		candidates = 1 << recent.id
	} else if s.wire.caps&capShort != 0 {
		trip := func(p *udpPath) time.Duration {
			if t := p.tx.roundTrip.value(); t > 0 {
				return t
			}
			return time.Hour
		}
		for i, p := range s.paths {
			if candidates&(1<<i) != 0 && trip(p)+moveDelay < trip(recent) {
				recent = p
			}
		}
		candidates = 1 << recent.id
	}
	sent := false
	for i, p := range s.paths {
		if candidates&(1<<i) == 0 || p.probeQueued {
			continue
		}
		if at := p.lastWrite.Add(every); now.Before(at) {
			next = earlier(next, at)
		} else if sent {
			next = earlier(next, now.Add(every/8))
		} else {
			s.probe(p)
			if p.probeQueued {
				s.lastKeep, s.keepEvery, sent = now, 0, true
			}
		}
	}
	return next
}

func (s *session) maintainPaths(now, next time.Time) time.Time {
	busy := now.Sub(s.lastTraffic) < busyFor
	rest := false
	var stalled uint16
	for i, p := range s.paths {
		if p == nil {
			continue
		}
		if p.writes.pending > 0 {
			if due := p.writes.waiting.Add(s.wantReports + s.answerWait(p)); now.Before(due) {
				next = earlier(next, due)
			} else {
				stalled |= 1 << i
			}
		}
		if !p.dead && p.checkDead(now) {
			s.pathChanged()
		}
		if !busy && !p.dead && s.activePaths&(1<<i) != 0 {
			rest = true
		}
		if len(p.tx.records) != 0 && now.Sub(p.lastWrite) > 5*time.Second && p.tx.flight() == 0 {
			p.tx.records = nil
		}
	}
	if s.stalled != stalled {
		s.stalled = stalled
		s.writable.wake()
		s.updateMTU()
	}
	s.evaluate(now)
	multi := bits.OnesCount16(s.openPaths()) > 1
	s.probeAt = 0
	for i, p := range s.paths {
		if p == nil || p.probeQueued {
			continue
		}
		if busy && p.dead && s.activePaths&(1<<i) != 0 && s.lastEval.Add(reportEvery).After(now) {
			next = earlier(next, s.lastEval.Add(reportEvery))
		}
		if due := s.questionAt(p, busy, rest); !due.IsZero() {
			if !now.Before(due) {
				s.probe(p)
				continue
			}
			next = earlier(next, due)
		}
		if multi && !rest && !p.dead && s.doubt&(1<<i) == 0 && !p.saveCredit() {
			next = s.samplePath(p, now, next, busy)
		}
	}
	if s.plan != nil {
		next = s.keepOpen(now, next)
		if s.canRenewFlows() {
			next = s.renewFlows(now, next)
		}
		next = s.renewLink(now, next)
		next = s.explore(now, next, busy)
	}
	return next
}
