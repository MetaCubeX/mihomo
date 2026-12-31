package tsubasa

import (
	"sort"
	"time"

	"github.com/metacubex/randv2"
)

const (
	stripePause = 2 * time.Millisecond
	briefSpan   = 8 * time.Millisecond
	smallStripe = 512
)

// Members of a stripe use one lane. Repairs can take other lanes, so
// each needs its own packet number and path for interpreting a tally.
type repairFlight struct {
	number uint64
	path   byte
	size   int
}

// The peer acknowledges a stripe as a whole, including data reconstructed
// from parity. Keep stream accounting separate from the encoded symbols.
type streamReceipt struct {
	id               uint64
	n                int
	open, fin, reset bool
}

type outputStripe struct {
	sentFrames                        []streamReceipt
	prefixes                          []int
	first, last                       uint64
	on                                *lane
	sent, quiet, rideBy               time.Time
	sources                           [][]byte
	ready                             []byte // consecutive repair symbols awaiting transmission
	readyAt                           int    // offset of the next symbol in ready
	buffers                           []*packetBuffer
	numbers                           []uint64
	flying                            []repairFlight
	size, longest                     int
	received, repairs, parity, flight int
	closed, done, optional, queued    bool

	sooner, priority, brief, crowded bool
	whole, burst, tail, ahead        bool
	target                           float64
	poke                             int
}

func (g *outputStripe) cost() int {
	if g.whole {
		return 1
	}
	return 2
}

func (g *outputStripe) symbolSize() int {
	return (g.longest+g.cost()-1)/g.cost() + symbolLengthSize
}

func (g *outputStripe) missing() int {
	return max(0, len(g.sources)-g.flight-g.received)
}

func (g *outputStripe) urgent() bool { return g.brief || g.sooner || g.size <= smallStripe }

func (g *outputStripe) confidence() float64 {
	if !g.crowded && (g.brief || g.priority || g.size <= smallStripe || g.sooner && len(g.sources) <= shortPackets) {
		return tailChance
	}
	return repairChance
}

func (g *outputStripe) advanceChance() float64 {
	if g.on.tx.limitedUntil != 0 || g.sooner {
		return repairChance
	}
	return bulkChance
}

type memberFlags struct {
	sent                              []streamReceipt
	sooner, priority, brief, optional bool
	last                              int // position of a final STREAM header, or zero for an explicit MEMBER
}

func (m *mux) closeFull(l *lane, now time.Time) {
	for _, g := range []*outputStripe{l.bulk, m.tx.short} {
		if g == nil {
			continue
		}
		limit := maxStripeSize
		if !g.brief {
			limit = min(limit, max(64, l.tx.rate.bdp()/l.tx.rate.mss))
		}
		if len(g.sources) >= limit || m.tx.number+1-g.first >= maxStripeSpan {
			m.closeStripe(g, now, true)
		}
	}
}

func (m *mux) member(l *lane, body []byte, flags memberFlags, now time.Time) ([]byte, *outputStripe) {
	t := &m.tx
	group := &l.bulk
	kind := byte(streamMember)
	if flags.priority || flags.brief {
		group, kind = &t.short, streamFastMember
	}
	g := *group
	if g != nil && (g.on != l || t.number-g.first >= maxStripeSpan || len(g.sources) >= maxStripeSize) {
		m.closeStripe(g, now, true)
		g = nil
	}
	if g == nil {
		g = &outputStripe{first: t.number, on: l, sent: now, optional: flags.optional}
		*group = g
		t.pending = append(t.pending, g)
	}
	if flags.last > 0 {
		if kind == streamFastMember {
			body[flags.last] |= lastBrief
		}
		body = be.AppendUint16(append(body, byte(len(g.sources))), uint16(t.number-g.first))
	} else {
		body = appendInts(append(body, kind), uint64(len(g.sources)), t.number-g.first)
	}
	g.sentFrames = append(g.sentFrames, flags.sent...)
	g.sources = append(g.sources, body)
	g.numbers = append(g.numbers, t.number)
	g.size += len(body)
	g.longest = max(g.longest, len(body))
	g.last = t.number
	g.flight++
	g.priority = g.priority || flags.priority
	g.brief = g.brief || flags.brief
	g.sooner = g.sooner || flags.sooner
	g.optional = g.optional && flags.optional
	g.burst = g.burst || !l.burst.first.IsZero() && !l.burst.ended
	t.inFlight++
	t.bytes += len(body)
	t.lastMember = t.number
	if flags.brief {
		gap := briefSpan
		if !t.lastDatagram.IsZero() {
			gap = min(gap, now.Sub(t.lastDatagram))
		}
		t.lastDatagram = now
		t.datagramGap = max(gap, t.datagramGap-t.datagramGap/16)
		stop := g.sent.Add(briefSpan)
		g.quiet = earlier(stop, now.Add(2*t.datagramGap))
		if t.datagramGap >= briefSpan || now.Add(t.datagramGap).After(stop) {
			g.quiet = now
		}
		m.reschedule()
	} else {
		if flags.priority {
			due := earlier(now.Add(stripePause), g.sent.Add(l.tx.rtt/8))
			if !g.brief || due.Before(g.quiet) {
				g.quiet = due
			}
			m.reschedule()
		}
		l.quietAt = time.Time{}
		l.quietDone = false
	}
	return body, g
}

func (m *mux) closeStripe(g *outputStripe, now time.Time, ahead bool) {
	if g.closed || g.done {
		return
	}
	g.closed = true
	size := m.packetSize()
	target := g.advanceChance()
	if m.tx.short == g {
		m.tx.short = nil
		g.tail = true
		target = g.confidence()
		if g.brief {
			g.whole = !g.priority && g.longest+repairHeader <= size*7/8
			if g.longest+repairHeader <= size/4 {
				g.rideBy = now.Add(briefSpan)
			}
			if now.Sub(m.tx.crowded) < g.on.trip() {
				g.crowded, g.tail, target = true, false, bulkChance
			}
		} else if g.size <= len(g.sources)*size/4 {
			g.rideBy = now.Add(briefSpan)
		}
	} else {
		if g.on.bulk == g {
			g.on.bulk = nil
		}
		g.whole = g.longest > size/2 && m.canSendWhole(g.on) && m.fitsWhole(g)
	}
	if ahead {
		m.tx.supply(g, target)
	}
}

// The first pause fixes the deadline. A pause counts as window pressure
// only if the application has had data queued for the entire interval.
func (m *mux) pause(l *lane, now time.Time, held bool) {
	switch {
	case l.quietDone || len(m.tx.pending) == 0:
		return
	case !l.quietAt.IsZero():
		l.quietHeld = l.quietHeld && held
	default:
		l.quietHeld = held
		l.quietAt = now.Add(stripePause)
		m.reschedule()
	}
}

func (m *mux) endBurst(l *lane, now time.Time) {
	l.quietAt, l.quietDone = time.Time{}, true
	if g := l.bulk; g != nil {
		m.closeStripe(g, now, l.quietHeld)
		g.tail = true
	}
	if l.quietHeld {
		return
	}
	l.burst.end(&l.tx)
	for _, g := range m.tx.pending {
		if g.on == l && g.closed {
			g.tail = true
			m.tx.supply(g, g.confidence())
		}
	}
	m.tx.certify = true
}

// Once there is no new data to fill the window, protect the final flight
// to the same confidence as a short request.
func (t *sender) protectTail() {
	if t.certify {
		t.certify = false
		for _, g := range t.pending {
			if g.tail && !g.crowded {
				t.supply(g, tailChance)
			}
		}
	}
}

type ackProgress struct {
	largest, settled, next uint64
	paths                  [maxPaths]uint64
	again                  float64
}

func (p *ackProgress) passed(path byte) uint64 { return max(p.settled, p.paths[path]) }

func (p *ackProgress) update(a *tally) bool {
	if a.largest < p.largest || a.next < p.next || a.settled < p.settled {
		return false
	}
	p.largest, p.settled, p.next = a.largest, a.settled, a.next
	if a.hasAgain {
		p.again = a.again
	}
	if a.paths != nil {
		for i, v := range a.paths {
			p.paths[i] = max(v, p.paths[i])
		}
	}
	return true
}

func (g *outputStripe) progress(p *ackProgress) {
	below := p.passed(g.on.id)
	i := sort.Search(len(g.numbers), func(i int) bool { return g.numbers[i] >= below })
	g.flight = len(g.numbers) - i
	kept := g.flying[:0]
	for _, r := range g.flying {
		if r.number >= p.passed(r.path) {
			kept = append(kept, r)
		}
	}
	g.flying = kept
}

func (m *mux) lostLane(l *lane, now time.Time) {
	t := &m.tx
	t.progress.paths[l.id] = t.number + 1
	for _, g := range t.pending {
		if g.on == l {
			m.closeStripe(g, now, false)
		}
		g.progress(&t.progress)
		m.review(g, now)
	}
}

func (m *mux) acknowledge(a *tally, now time.Time) {
	t := &m.tx
	if a.largest > t.number {
		// The token must refer to an older session at the peer.
		m.terminate(errSessionClosed)
		return
	}
	if !t.progress.update(a) {
		return
	}
	t.settle(a.largest)
	status := a.stripes
	var last uint64
	if len(status) > 0 {
		last = status[len(status)-1].first
	}
	for _, g := range t.pending {
		for len(status) > 0 && status[0].first < g.first {
			status = status[1:]
		}
		n := len(g.sources)
		switch {
		case g.last < a.next:
			g.received = n
		case len(status) > 0 && status[0].first == g.first:
			v := status[0]
			if v.whole {
				if g.closed {
					g.received = n
				}
			} else {
				g.received = min(n, v.packets)
				g.repairs = min(g.parity, v.repairs)
			}
		case g.first < t.progress.passed(g.on.id) && (!a.more || g.first < last):
			g.received = sort.Search(n, func(i int) bool { return g.numbers[i] >= a.next })
			g.repairs = 0
		default:
			continue
		}
		g.progress(&t.progress)
		if g.received == n {
			g.flight = 0
		}
		m.review(g, now)
	}
	m.releaseStripes(now)
	if a.more && len(a.stripes) > 0 && (len(t.pending) == 0 || a.stripes[0].first < t.pending[0].first) {
		t.ping = true
	}
	if len(t.pending) > 0 || t.ping {
		m.reschedule()
	}
}

func (m *mux) releaseStripes(now time.Time) {
	t := &m.tx
	left := t.pending[:0]
	for _, g := range t.pending {
		if !g.done && !g.settled() {
			left = append(left, g)
			continue
		}
		g.done = true
		for _, f := range g.sentFrames {
			if c := m.streams[f.id]; c != nil {
				c.unacked -= f.n
				c.openAcked = c.openAcked || f.open
				c.finAcked = c.finAcked || f.fin
				c.resetAcked = c.resetAcked || f.reset
				c.reap()
			}
		}
		g.sentFrames = nil
		t.inFlight -= len(g.sources)
		t.bytes -= g.size
		for _, b := range g.buffers {
			b.release()
		}
		g.buffers = nil
		g.ready = nil
		g.sources, g.numbers, g.flying = nil, nil, nil
	}
	if len(left) == len(t.pending) {
		return
	}
	for i := len(left); i < len(t.pending); i++ {
		t.pending[i] = nil
	}
	t.pending = left
	t.pruneRepairs()
	if len(t.pending) == 0 && m.wire.client && t.lastMember >= t.peerMark+maxUnreportedMembers {
		t.markAt = now.Add(time.Second + time.Duration(randv2.IntN(int(time.Second))))
	}
	m.writable.wake()
	m.reschedule()
}
