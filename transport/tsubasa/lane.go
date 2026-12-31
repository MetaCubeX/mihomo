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

// Retire the old identity before reusing a path number. Outstanding
// stripes keep referring to the old lane.
func (m *mux) retireLane(l *lane, now time.Time) {
	if l == m.main || l.helper || m.trying(l) {
		m.finishTrial()
	}
	if m.quick == l {
		m.quick = nil
	}
	if m.main == l {
		m.main = nil
	}
	m.lostLane(l, now)
	saved := l.learned()
	saved.udpPath, saved.helper = nil, false
	saved.retry, saved.backoff = time.Time{}, 0
	m.previous.lanes[l.id], m.lanes[l.id] = saved, nil
}

// The path counters include probes. Measure variation using just the
// traffic outside of probes, but feed all deliveries to the burst pacer.
func (l *lane) feedback(now time.Time) {
	q := &l.tx
	if l.counted < q.counted {
		n, lost := q.counted-l.counted, q.missing-l.missing
		l.counted, l.missing = q.counted, q.missing
		l.burst.feedback(n, lost, q)
		l.losses.add(n, lost, now)

		old, current := l.observed, q.unforced
		l.observed = current
		change := (current.sent - current.received) - (old.sent - old.received)
		l.losses.variation.add(current.sent-old.sent, change)
	}
	l.burst.expire(now, q)
}

func (m *mux) refresh(now time.Time) bool {
	mask, doubt, spread := m.streamPaths(now)
	if mask == 0 {
		return false
	}
	paths := mask | m.mask
	m.mask, m.spread = mask, spread
	m.widest, m.worth = 0, 0
	for ; paths != 0; paths &= paths - 1 {
		id := bits.TrailingZeros16(paths)
		p, l := m.paths[id], m.lanes[id]
		if l != nil && (mask&(1<<id) == 0 || l.udpPath != p) {
			m.retireLane(l, now)
			l = nil
		}
		if mask&(1<<id) != 0 {
			if l == nil {
				l = m.newLane(p)
				m.lanes[id] = l
			}
			l.doubtful = doubt&(1<<id) != 0
			m.widest = max(m.widest, p.tx.rate.window())
			m.worth = max(m.worth, p.tx.rate.bdp())
			l.feedback(now)
		}
	}
	m.compareQueues()
	return true
}

func (l *lane) trip() time.Duration {
	if l.tx.rtt > 0 {
		return l.tx.rtt
	}
	return initialRTT
}

func transferTime(bytes int, rate float64) time.Duration {
	switch {
	case bytes <= 0:
		return 0
	case rate <= 0:
		return time.Hour
	default:
		return time.Duration(float64(bytes) / rate * float64(time.Second))
	}
}

func (l *lane) takes(bytes int) time.Duration {
	r := &l.tx.rate
	floor := float64(min(r.window(), r.initial())) / l.trip().Seconds()
	return transferTime(bytes, max(floor, r.bandwidth))
}

// Give the current bulk path credit for growth during startup. Account
// for full rounds at increasing rates, then for the partial last round.
func (l *lane) finish(bytes int) time.Duration {
	q := &l.tx
	if q.rate.filled || q.rtt == 0 {
		return l.takes(bytes)
	}
	remaining := float64(bytes)
	speed := q.rate.pace(q.rtt)
	for elapsed := time.Duration(0); speed > 0; elapsed += q.rtt {
		budget := speed * q.rtt.Seconds()
		if remaining <= budget {
			return elapsed + time.Duration(remaining/speed*float64(time.Second))
		}
		remaining -= budget
		speed *= startupGain
	}
	return time.Hour
}

func (l *lane) idle(now time.Time) bool {
	return now.Sub(l.last) > l.tx.rtt && l.tx.flight() < l.tx.rate.initial()/8
}

func (l *lane) loss() float64 {
	d := l.tx.normal
	return (d.sent - d.received + 1) / (d.sent + 2)
}

// A pending ACK can either release a full window in the future or be so
// overdue that we should penalize the path. A fresh report bounds that
// penalty even if it did not acknowledge the oldest packet.
func (l *lane) reportWait(now time.Time) (wait, late time.Duration) {
	sent := l.tx.sinceSent(l.epoch)
	if sent.IsZero() {
		return 0, 0
	}
	due := sent.Add(l.tx.rtt)
	if due.After(now) {
		return due.Sub(now), 0
	}
	overdue := min(now.Sub(due), now.Sub(l.tx.heard))
	slack := max(l.tx.rtt/4, 4*l.tx.deviation)
	return 0, max(0, overdue-slack)
}

func (l *lane) outstanding() int { return l.tx.flight() + l.writes.bytes }

func (l *lane) full() bool { return l.udpPath.full() || l.spent() }

func (l *lane) fits(size, windows int) bool {
	if l.tx.rate.mode == probeRTT {
		windows = 1
	}
	return size+l.outstanding() <= l.tx.rate.window()*windows
}

// The delay estimates share the same unknown clock offset. Account for
// both the sender's pacing clock and the queue already on the path.
func (l *lane) arrival(size, windows int, now time.Time, ignoreLate bool) time.Duration {
	if l.doubtful {
		return time.Hour
	}
	q := &l.tx
	delay := q.low.value()
	wait, penalty := l.reportWait(now)
	if ignoreLate {
		penalty = 0
	}
	ready := max(l.next.Sub(now), q.out-delay)
	if size+l.outstanding() > q.rate.window()*windows {
		ready = max(ready, wait)
	}
	retry := time.Duration(float64(q.rtt) * l.loss())
	return max(ready, penalty) + l.takes(size) + delay + retry
}

// A challenger has to clear any unmeasured startup flight at its current
// speed before its estimate can displace the incumbent.
func (l *lane) conservative(size, windows int, now time.Time) time.Duration {
	at := l.arrival(size, windows, now, false)
	if l.tx.rate.filled {
		return at
	}
	sent := l.tx.sinceSent(l.epoch)
	if sent.IsZero() {
		return at
	}
	return at + max(0, l.takes(l.tx.flight())-now.Sub(sent))
}

func (a *scheduler) chooseMain(backlog, size int, now time.Time) {
	current := a.main
	if current != nil && !current.doubtful && current.tx.rate.initial() >= backlog {
		return
	}
	// Reuse the projection across challengers until one wins. Only the
	// common clock offset depends on the pair being compared.
	var incumbent laneChoice
	for paths := a.mask; paths != 0; paths &= paths - 1 {
		l := a.lanes[bits.TrailingZeros16(paths)]
		if current == nil {
			current = l
			continue
		}
		if current == l {
			continue
		}
		if incumbent.lane != current {
			rested := current == a.main && (now.Sub(current.started) < current.tx.rtt || current.idle(now))
			incumbent.lane = current
			incumbent.at = current.arrival(size, 1, now, rested) + current.finish(backlog)
		}
		origin := min(current.tx.low.value(), l.tx.low.value())
		finish := l.conservative(size, 1, now) + l.takes(backlog)
		if finish-origin < (incumbent.at-origin)*3/4 {
			current.helper, l.helper = l.helper, false
			current = l
		}
	}
	if current != a.main {
		a.finishTrial()
		a.main = current
	}
}

// A tie keeps the first candidate. For a short packet the last winner
// also gets a margin of half the combined RTT deviations.
type laneChoice struct {
	lane *lane
	at   time.Duration
}

func (c *laneChoice) consider(l *lane, at time.Duration) {
	if c.lane == nil || at < c.at {
		c.lane, c.at = l, at
	}
}

func (a *scheduler) fastest(size, windows int, now time.Time) *lane {
	var pick laneChoice
	paths := a.mask
	if l := a.quick; l != nil {
		paths &^= 1 << l.id
		if !l.full() {
			if paths == 0 {
				return l
			}
			pick = laneChoice{l, l.arrival(size, windows, now, false)}
		}
	}
	for paths != 0 {
		l := a.lanes[bits.TrailingZeros16(paths)]
		paths &= paths - 1
		if l.full() {
			continue
		}
		if pick.lane == nil && paths == 0 {
			pick.lane = l
			break
		}
		at := l.arrival(size, windows, now, false)
		if pick.lane == nil || at+(l.tx.deviation+pick.lane.tx.deviation)/2 < pick.at {
			pick = laneChoice{l, at}
		}
	}
	a.quick = pick.lane
	return pick.lane
}

// Divert a response only when the other path can take all of it now.
func (a *scheduler) forStream(left, size, windows int, now time.Time) *lane {
	main := a.main
	if main.full() {
		return a.fastest(size, windows, now)
	}
	paths := a.mask &^ (1 << main.id)
	if paths == 0 || left > a.widest {
		return main
	}
	pick := laneChoice{main, main.arrival(size, windows, now, false) + main.finish(left)}
	for ; paths != 0; paths &= paths - 1 {
		l := a.lanes[bits.TrailingZeros16(paths)]
		if l.full() || l.doubtful {
			continue
		}
		if left+size+l.outstanding() <= windows*l.tx.rate.window() {
			jitter := (main.tx.deviation + l.tx.deviation) / 2
			pick.consider(l, l.conservative(size, windows, now)+l.takes(left)+jitter)
		}
	}
	return pick.lane
}

func (a *scheduler) spare(exclude uint16, size int, now time.Time) (*lane, time.Duration) {
	var pick laneChoice
	for paths := a.mask &^ exclude; paths != 0; paths &= paths - 1 {
		l := a.lanes[bits.TrailingZeros16(paths)]
		if !l.full() && !l.doubtful {
			pick.consider(l, l.arrival(size, 2, now, false))
		}
	}
	return pick.lane, pick.at
}

func (a *scheduler) assists(l *lane, size, backlog int, now time.Time) bool {
	switch {
	case backlog == 0 || l.doubtful:
		return false
	case l == a.main:
		return true
	case !l.helper && !a.trying(l):
		if _, late := a.main.reportWait(now); late == 0 {
			return false
		}
	}
	end := a.main.arrival(size, 1, now, false) + a.main.finish(backlog)
	return l.conservative(size, 1, now) < end
}

func (a *scheduler) helperFor(first *lane, size, backlog int, now time.Time, next *time.Time) *lane {
	var pick laneChoice
	for paths := a.mask &^ (1 << first.id); paths != 0; paths &= paths - 1 {
		l := a.lanes[bits.TrailingZeros16(paths)]
		if l.full() || !a.assists(l, size, backlog, now) {
			continue
		}
		if l.fits(size, 1) && l.paceReady(now, next) {
			pick.consider(l, l.arrival(size, 1, now, false))
		}
	}
	return pick.lane
}

func (l *lane) demand(n int, now time.Time) {
	l.tx.rate.checkResume(now, n)
	l.tx.offer(n)
}

const maxLoad = 1 << 30

// An idle lane with room for more data is application limited. Only offer
// it the whole backlog if it can help finish that backlog sooner.
func (m *mux) offer(first *lane, waiting, backlog, size int, now time.Time) {
	if !m.longSince.IsZero() && m.mask&(m.mask-1) == 0 {
		// A writer keeping its share full has more to give this path.
		waiting = maxLoad
	}
	first.demand(waiting, now)
	empty := m.tx.backlog == 0 && m.tx.inFlight > 0
	for paths := m.mask; paths != 0; paths &= paths - 1 {
		l := m.lanes[bits.TrailingZeros16(paths)]
		if empty {
			m.pause(l, now, false)
		}
		if l == first {
			continue
		}
		flight := l.tx.flight()
		help := m.assists(l, size, backlog, now)
		if help {
			l.demand(backlog, now)
			if m.share(l) < 1 {
				l.tx.rate.freeze = now.Add(2 * l.tx.rtt)
			}
		} else if flight != 0 {
			l.demand(0, now)
		}
		if flight > 0 {
			if !l.fits(size, 1) {
				m.pause(l, now, true)
			} else if !help {
				l.tx.dry()
				m.pause(l, now, false)
			}
		}
	}
}

func (l *lane) paceReady(now time.Time, next *time.Time) bool {
	if l.next.Sub(now) > 2*paceQuantum {
		*next = earlier(*next, l.next.Add(-paceQuantum))
		if l.heldAt.IsZero() {
			l.heldAt = now
		}
		return false
	}
	return true
}

func (l *lane) pace(bytes int, rate float64, now time.Time) {
	if rate > 0 {
		start := now.Add(-2 * paceQuantum)
		if l.next.After(start) {
			start = l.next
		}
		l.next = start.Add(transferTime(bytes, rate))
	}
}

func (m *mux) charge(l *lane, n int, speed float64, now time.Time) {
	if l.idle(now) {
		l.started = now
	}
	l.last = now
	if !l.heldAt.IsZero() {
		l.tx.rate.pacingGap(now.Sub(l.heldAt))
		l.heldAt = time.Time{}
	}
	// Charge at most one packet of accumulated feedback to this send.
	l.pace(n+min(n, l.reportBytes), speed, now)
	l.reportBytes = 0
	if limit := m.config.MaxRate; limit > 0 {
		line := &m.line
		if m.server != nil {
			line = &m.server.line
		}
		at := line.reserve(now, n+m.wire.prefixSize(), limit)
		if at.After(l.next) {
			l.next = at
		}
	}

	// A temporary path borrows the main path's budget. During a trial
	// the extra phase defers the charge until the verdict is known.
	main := m.main
	switch {
	case l == main || l.helper || !main.tx.rate.filled:
		return
	case m.trying(l) && m.trial.extra:
		m.trial.borrowed += n
	default:
		main.pace(n, main.tx.rate.pace(main.tx.rtt), now)
	}
}
