package tsubasa

import (
	"math/bits"
	"time"
)

const (
	paceQuantum  = time.Millisecond
	shortPackets = 4
	trialShare   = .25
	minShare     = 1. / 16
	trialTrip    = 20 * time.Millisecond
)

// The link accounts for all bytes on a socket. Each mux owns the pacing
// clock and the decision to use that socket for the next stream packet.
type lane struct {
	*udpPath
	doubtful                    bool
	epoch                       time.Time
	next, heldAt, last, started time.Time
	reportBytes                 int
	helper                      bool
	pinned, retry               time.Time
	backoff                     time.Duration
	history                     delayHistory
	variable, shared            bool
	burst                       burstRate
	losses                      stripeLoss
	observed                    delivery
	bulk                        *outputStripe
	quietAt                     time.Time
	quietDone, quietHeld        bool
	counted, missing            uint64
}

type scheduler struct {
	lanes                 [maxPaths]*lane
	mask                  uint16
	spread, widest, worth int
	main, quick           *lane
	longSince             time.Time
	trial                 *laneTrial
}

func (m *mux) refresh(now time.Time) bool {
	mask, doubt, spread := m.streamPaths(now)
	if mask == 0 {
		return false
	}
	a := &m.scheduler
	a.mask, a.spread, a.widest, a.worth = mask, spread, 0, 0
	for i, p := range m.paths {
		l := a.lanes[i]
		if l != nil && (l.udpPath != p || mask&(1<<i) == 0) {
			if a.trial != nil && (a.trial.candidate == l || l.helper || a.main == l) {
				a.finishTrial()
			}
			if l == a.main {
				a.main = nil
			}
			if l == a.quick {
				a.quick = nil
			}
			m.lostLane(l, now)
			old := l.learned()
			old.helper, old.retry, old.backoff = false, time.Time{}, 0
			old.udpPath = nil
			m.previous.lanes[i] = old
			l = nil
			a.lanes[i] = nil
		}
		if mask&(1<<i) == 0 {
			continue
		}
		if l == nil {
			l = m.newLane(p)
			a.lanes[i] = l
		}
		l.doubtful = doubt&(1<<i) != 0
		a.widest = max(a.widest, p.tx.rate.window())
		a.worth = max(a.worth, p.tx.rate.bdp())
		if p.tx.counted > l.counted {
			n, lost := p.tx.counted-l.counted, p.tx.missing-l.missing
			l.burst.feedback(n, lost, &p.tx)
			l.losses.add(n, lost, now)
			d := p.tx.unforced
			l.losses.variation.add(d.sent-l.observed.sent, (d.sent-d.received)-(l.observed.sent-l.observed.received))
			l.observed = d
			l.counted, l.missing = p.tx.counted, p.tx.missing
		}
		l.burst.expire(now, &p.tx)
	}
	a.compareQueues()
	return true
}

func (l *lane) trip() time.Duration {
	if l.tx.rtt <= 0 {
		return initialRTT
	}
	return l.tx.rtt
}

func (l *lane) speed() float64 {
	r := &l.tx.rate
	return max(r.bandwidth, float64(min(r.initial(), r.window()))/l.trip().Seconds())
}

func transferTime(bytes int, rate float64) time.Duration {
	if bytes <= 0 {
		return 0
	}
	if rate <= 0 {
		return time.Hour
	}
	return time.Duration(float64(bytes) / rate * float64(time.Second))
}

func (l *lane) takes(bytes int) time.Duration {
	return transferTime(bytes, l.speed())
}

// While finding the delivery rate, allow the incumbent to keep increasing
// its pace each round. A challenger has to win at its measured speed.
func (l *lane) finish(bytes int) time.Duration {
	if l.tx.rate.filled || l.tx.rtt == 0 {
		return l.takes(bytes)
	}
	speed := l.tx.rate.pace(l.tx.rtt)
	left := float64(bytes)
	var elapsed time.Duration
	for speed > 0 && left > speed*l.tx.rtt.Seconds() {
		left -= speed * l.tx.rtt.Seconds()
		elapsed += l.tx.rtt
		speed *= startupGain
	}
	if speed <= 0 {
		return time.Hour
	}
	return elapsed + time.Duration(left/speed*float64(time.Second))
}

func (l *lane) reportWait(now time.Time) (wait, late time.Duration) {
	at := l.tx.sinceSent(l.epoch)
	if at.IsZero() {
		return
	}
	due := at.Add(l.tx.rtt).Sub(now)
	jitter := max(4*l.tx.deviation, l.tx.rtt/4)
	return max(due, 0), max(min(-due, now.Sub(l.tx.heard))-jitter, 0)
}

func (l *lane) rested(now time.Time) bool {
	return now.Sub(l.started) < l.tx.rtt || now.Sub(l.last) > l.tx.rtt && l.tx.flight() < l.tx.rate.initial()/8
}

func (l *lane) loss() float64 {
	d := l.tx.normal
	return (d.sent - d.received + 1) / (d.sent + 2)
}

// Arrival times include the common difference between the endpoints'
// clocks. Subtract it before comparing relative completion times.
func (l *lane) arrival(size, windows int, now time.Time, ignoreLate bool) time.Duration {
	if l.doubtful {
		return time.Hour
	}
	wait, late := l.reportWait(now)
	if ignoreLate {
		late = 0
	}
	delay := l.tx.low.value()
	start := max(max(l.next.Sub(now), l.tx.out-delay), late)
	if l.outstanding()+size > windows*l.tx.rate.window() {
		start = max(start, wait)
	}
	return start + l.takes(size) + delay + time.Duration(l.loss()*float64(l.tx.rtt))
}

func (l *lane) conservative(size, windows int, now time.Time) time.Duration {
	t := l.arrival(size, windows, now, false)
	if !l.tx.rate.filled {
		if at := l.tx.sinceSent(l.epoch); !at.IsZero() {
			t += max(l.takes(l.tx.flight())-now.Sub(at), 0)
		}
	}
	return t
}

func (a *scheduler) chooseMain(backlog, size int, now time.Time) {
	best := a.main
	if best != nil && !best.doubtful && backlog <= best.tx.rate.initial() {
		return
	}
	for _, l := range a.lanes {
		if l == nil || l == best {
			continue
		}
		if best == nil {
			best = l
			continue
		}
		base := min(l.tx.low.value(), best.tx.low.value())
		alternative := l.conservative(size, 1, now) - base + l.takes(backlog)
		incumbent := best.arrival(size, 1, now, best == a.main && best.rested(now)) - base + best.finish(backlog)
		if alternative < incumbent*3/4 {
			best.helper, l.helper = l.helper, false
			best = l
		}
	}
	if best != a.main {
		a.finishTrial()
		a.main = best
	}
}

// Treat the previous winner as the first candidate. The next lane has
// to save more time than the mean jitter of the two paths.
func (a *scheduler) fastest(size, windows int, now time.Time) *lane {
	paths := a.mask
	id := bits.TrailingZeros16(paths)
	if a.quick != nil {
		id = int(a.quick.id)
	}
	var winner *lane
	var eta time.Duration
	for ; paths != 0; id = bits.TrailingZeros16(paths) {
		paths &^= 1 << id
		l := a.lanes[id]
		if l.full() {
			continue
		}
		if paths == 0 && winner == nil {
			winner = l
			break
		}
		at := l.arrival(size, windows, now, false)
		if winner != nil && at+(winner.tx.deviation+l.tx.deviation)/2 >= eta {
			continue
		}
		winner, eta = l, at
	}
	a.quick = winner
	return winner
}

// A small response may leave the main queue if it fits entirely in the
// other window and still arrives sooner after allowing for RTT variance.
func (a *scheduler) forStream(left, size, windows int, now time.Time) *lane {
	if a.main.full() {
		return a.fastest(size, windows, now)
	}
	if left > a.widest || a.mask&(a.mask-1) == 0 {
		return a.main
	}
	best := a.main
	earliest := best.arrival(size, windows, now, false) + best.finish(left)
	for _, l := range a.lanes {
		if l == nil || l == a.main || l.doubtful || l.full() || l.outstanding()+left+size > windows*l.tx.rate.window() {
			continue
		}
		eta := l.conservative(size, windows, now) + l.takes(left) + (l.tx.deviation+a.main.tx.deviation)/2
		if eta < earliest {
			best, earliest = l, eta
		}
	}
	return best
}

func (a *scheduler) assists(l, first *lane, size, backlog int, now time.Time) bool {
	if l == nil || l == first || l.doubtful || backlog == 0 {
		return false
	}
	if l == a.main {
		return true
	}
	_, late := a.main.reportWait(now)
	if !l.helper && !a.trying(l) && late == 0 {
		return false
	}
	return l.conservative(size, 1, now) < a.main.arrival(size, 1, now, false)+a.main.finish(backlog)
}

func (l *lane) outstanding() int {
	return l.tx.flight() + l.writes.bytes
}

func (l *lane) fits(size, windows int) bool {
	if l.tx.rate.mode == probeRTT {
		windows = 1
	}
	return l.outstanding()+size <= windows*l.tx.rate.window()
}

func (l *lane) ready(size, windows int, now time.Time, next *time.Time) bool {
	return l.fits(size, windows) && l.paceReady(now, next)
}

func (l *lane) paceReady(now time.Time, next *time.Time) bool {
	if l.next.Sub(now) <= 2*paceQuantum {
		return true
	}
	if l.heldAt.IsZero() {
		l.heldAt = now
	}
	*next = earlier(*next, l.next.Add(-paceQuantum))
	return false
}

// Tell each path how much of the queue it could actually send. A path we
// leave idle despite an open window must not lower its delivery estimate.
func (m *mux) offer(first *lane, waiting, backlog, size int, now time.Time) {
	first.tx.rate.checkResume(now, waiting)
	first.tx.offer(waiting)
	for _, l := range m.lanes {
		if l != nil && m.tx.backlog == 0 && m.tx.inFlight > 0 {
			m.pause(l, now, false)
		}
		if l == nil || l == first {
			continue
		}
		assist := m.assists(l, first, size, backlog, now)
		if assist {
			l.tx.rate.checkResume(now, backlog)
			l.tx.offer(backlog)
			if m.share(l) < 1 {
				l.tx.rate.freeze = now.Add(2 * l.tx.rtt)
			}
		} else if l.tx.flight() > 0 {
			l.tx.rate.checkResume(now, 0)
			l.tx.offer(0)
		}
		if l.tx.flight() == 0 {
			continue
		}
		if !l.fits(size, 1) {
			m.pause(l, now, true)
		} else if !assist {
			l.tx.dry()
			m.pause(l, now, false)
		}
	}
}

func (a *scheduler) helperFor(first *lane, size, backlog int, now time.Time, next *time.Time) *lane {
	var best *lane
	var earliest time.Duration
	for _, l := range a.lanes {
		if !a.assists(l, first, size, backlog, now) || l.full() || !l.ready(size, 1, now, next) {
			continue
		}
		eta := l.arrival(size, 1, now, false)
		if best == nil || eta < earliest {
			best, earliest = l, eta
		}
	}
	return best
}

func (l *lane) pace(bytes int, rate float64, now time.Time) {
	if rate <= 0 {
		return
	}
	if floor := now.Add(-2 * paceQuantum); l.next.Before(floor) {
		l.next = floor
	}
	l.next = l.next.Add(transferTime(bytes, rate))
}

func (m *mux) charge(l *lane, n int, speed float64, now time.Time) {
	a := &m.scheduler
	if !l.heldAt.IsZero() {
		l.tx.rate.pacingGap(now.Sub(l.heldAt))
		l.heldAt = time.Time{}
	}
	if now.Sub(l.last) > l.tx.rtt && l.tx.flight() < l.tx.rate.initial()/8 {
		l.started = now
	}
	l.last = now
	l.pace(n+min(l.reportBytes, n), speed, now)
	l.reportBytes = 0
	if m.config.MaxRate > 0 {
		line := &m.line
		if m.server != nil {
			line = &m.server.line
		}
		if at := line.reserve(now, n+m.wire.prefixSize(), m.config.MaxRate); at.After(l.next) {
			l.next = at
		}
	}
	if l != a.main && !l.helper && a.main.tx.rate.filled {
		if a.trying(l) && a.trial.extra {
			a.trial.borrowed += n
		} else {
			a.main.pace(n, a.main.tx.rate.pace(a.main.tx.rtt), now)
		}
	}
}

func (a *scheduler) spare(exclude uint16, size int, now time.Time) (*lane, time.Duration) {
	var best *lane
	var earliest time.Duration
	for mask := a.mask &^ exclude; mask != 0; mask &= mask - 1 {
		l := a.lanes[bits.TrailingZeros16(mask)]
		if l.doubtful || l.full() {
			continue
		}
		t := l.arrival(size, 2, now, false)
		if best == nil || t < earliest {
			best, earliest = l, t
		}
	}
	return best, earliest
}
