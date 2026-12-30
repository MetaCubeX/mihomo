package tsubasa

import (
	"math"
	"time"

	"github.com/metacubex/randv2"
)

const (
	mtuFloor    = 508
	mtuFallback = 1220
	mtuSteps    = 8

	quicGrowAfter   = 90
	quicLargePacket = 1000
)

// A QUIC server starts each flow at the client's packet size, including
// returning flows that retain the previous path's MTU estimate.
func (w *wire) initialShortPackets() uint8 {
	if w.mode != quic || w.client {
		return 0
	}
	return uint8(quicGrowAfter + randv2.IntN(quicGrowAfter))
}

// The outer prefix is not included in the peer's byte counters. Keep the
// search in wire bytes, converting only at the boundary with pathQuality.
type pathMTU struct {
	limit, low, high, confirmed int
	final, queued, waiting      bool
	due, answered               time.Time
	rest                        time.Duration
	probes                      [mtuSteps + 2]sizeProbe
	sentCount                   int
}

type sizeProbe struct {
	number  uint64
	size    int
	arrived bool
}

// Probes waiting on the old socket will be discarded when dequeued.
func (r *pathMTU) requeue(now time.Time) {
	if r.queued {
		r.queued, r.sentCount, r.due = false, 0, now
	}
}

func (s *session) restoreMTU(p *udpPath, size int) {
	if size <= 0 || size >= s.maxWireSize() || p.mtu.queued || p.mtu.waiting {
		return
	}
	p.mtu = pathMTU{limit: size, low: size, high: s.maxWireSize(), confirmed: size, final: true}
	if s.wire.caps&capProbed != 0 {
		p.mtu.due = s.epoch
	}
}

// A stalled writer can temporarily divert traffic to a standby path.
// Keep packets small enough for both routes until normal service resumes.
func (s *session) mtuPaths() uint16 {
	return s.activePaths | s.writablePaths(s.activePaths)
}

func (s *session) updateMTU() {
	active := s.mtuPaths()
	s.pathMTU = 0
	short := false
	for i, p := range s.paths {
		if p == nil {
			continue
		}
		n := p.mtu.limit
		p.tx.limit = max(0, n-s.wire.prefixSize())
		if active&(1<<i) == 0 {
			continue
		}
		short = short || p.warmup > 0
		if n > 0 && (s.pathMTU == 0 || n < s.pathMTU) {
			s.pathMTU = n
		}
	}
	// The congestion window tracks what the path can carry even while
	// the QUIC look limits the size of packets being sent.
	size := s.negotiatedMTU()
	if s.pathMTU > 0 {
		size = min(size, s.pathMTU)
	}
	if short {
		s.pathMTU = min(size, initialSize)
	}
	for _, p := range s.paths {
		if p != nil && size > 0 {
			p.tx.rate.mss = size
		}
	}
}

func (s *session) checkMTU(p *udpPath, number uint64, bitmap []byte, now time.Time) {
	r, q := &p.mtu, &p.tx
	if q.vanished != 0 {
		if q.vanished != q.drops {
			s.checkLengths()
		}
		q.vanished = 0
	}
	if r.limit == 0 && q.drops == 0 && q.suspect == 0 && len(bitmap) < reportBitmapSize {
		return
	}
	size := s.wireSize()
	sent := size - s.wire.prefixSize()
	blocked := q.drops > 0 && q.drops <= sent
	if s.wire.caps&capProbed == 0 {
		if blocked {
			r.limit = max(mtuFloor, min(mtuFallback, q.drops+s.wire.prefixSize()-1))
			s.checkLengths()
			s.updateMTU()
			s.reschedule()
		}
		return
	}
	if r.queued {
		return
	}
	longer := r.received(number, bitmap)
	switch {
	case longer && !r.waiting, r.waiting && number >= r.probes[len(r.probes)-1].number:
		if r.decide(now, s.maxWireSize(), s.wire.prefixSize(), q) {
			s.checkLengths()
		}
	case r.waiting || !r.due.IsZero() && !now.Before(r.due):
		return
	case blocked || q.suspect > 0 && q.suspect <= sent && now.Sub(r.answered) >= r.rest:
		// A half-packet repair still has to fit during the search.
		r.low, r.high = max(mtuFloor, size/2+48), size
		r.limit, r.confirmed, r.due, r.final = r.low, 0, now, false
	default:
		return
	}
	s.updateMTU()
	s.reschedule()
}

func (r *pathMTU) sent(number uint64, size int) {
	r.probes[r.sentCount] = sizeProbe{number: number, size: size}
	r.sentCount++
	if r.sentCount == len(r.probes) {
		r.queued, r.waiting = false, true
	}
}

func (r *pathMTU) received(number uint64, bitmap []byte) bool {
	if len(bitmap) < reportBitmapSize || r.sentCount == 0 {
		return false
	}
	bits := [2]uint64{be.Uint64(bitmap), be.Uint64(bitmap[8:])}
	longer := false
	for i := range r.probes[:r.sentCount] {
		p := &r.probes[i]
		if d := number - p.number; !p.arrived && d < reportBitmapBits && bits[d/64]&(1<<(d%64)) != 0 {
			p.arrived = true
			longer = longer || r.limit > 0 && p.size > r.limit
		}
	}
	return longer
}

func (r *pathMTU) decide(now time.Time, maxSize, prefix int, q *pathQuality) bool {
	largest, miss := 0, 0
	for _, p := range r.probes {
		if p.arrived {
			largest = max(largest, p.size)
		}
	}
	for _, p := range r.probes {
		if p.size > largest && (miss == 0 || p.size < miss) {
			miss = p.size
		}
	}
	q.delivered(largest - prefix)
	r.waiting, r.due = false, now
	switch {
	case largest >= maxSize:
		*r = pathMTU{answered: now, rest: min(10*time.Minute, max(2*r.rest, time.Second))}
	case largest == 0 && r.confirmed > 0:
		r.confirmed = 0 // retry at the last known size before treating an outage as a smaller MTU
	case largest == 0 && r.low > mtuFloor:
		r.low, r.high, r.final = max(mtuFloor, r.low/2), miss, false
		r.limit = r.low
	case largest <= r.low && r.final:
		fresh := r.rest < 30*time.Second
		r.rest = min(10*time.Minute, max(2*r.rest, 30*time.Second))
		r.answered, r.due = now, now.Add(r.rest)
		return fresh
	default:
		r.confirmed = max(largest, mtuFloor)
		r.limit, r.low, r.high, r.final = r.confirmed, r.confirmed, miss, false
		if miss-r.low <= 8 {
			r.high, r.final = maxSize, true
		}
	}
	return false
}

// Each search step is bracketed by packets of the safe size. Request an
// immediate report on the last one, even if all longer packets are lost.
func (s *session) maintainMTU(now, next time.Time) time.Time {
	active := s.mtuPaths()
	for i, p := range s.paths {
		if p == nil {
			continue
		}
		r := &p.mtu
		if active&(1<<i) == 0 {
			if r.confirmed == 0 && r.limit != 0 && !r.queued {
				*r = pathMTU{}
				s.updateMTU()
			}
			continue
		}
		if r.due.IsZero() {
			continue
		}
		if now.Before(r.due) {
			next = earlier(next, r.due)
			continue
		}
		if cap(s.out)-len(s.out) < len(r.probes) {
			next = earlier(next, now.Add(time.Millisecond))
			continue
		}
		r.queued, r.sentCount, r.due = true, 0, time.Time{}
		var sizes [mtuSteps + 2]int
		sizes[0], sizes[mtuSteps+1] = r.low, r.low
		for j := 1; j <= mtuSteps; j++ {
			sizes[j] = r.low + (r.high-r.low)*j/mtuSteps
		}
		randv2.Shuffle(mtuSteps, func(i, j int) { sizes[i+1], sizes[j+1] = sizes[j+1], sizes[i+1] })
		for j, n := range sizes {
			b := s.probeFrame(math.MaxUint32, n)
			if j == mtuSteps+1 {
				b[0] |= flagWantReport
			}
			s.enqueue(outboundFrame{data: b, path: p, filler: true, measuring: true})
		}
	}
	return next
}

func (s *session) applySizes(low, high, limit int) bool {
	if limit == 0 {
		limit = s.baseMTU
	}
	if limit < mtuFloor || high < low || high > 0 && (low == 0 || low < mtuFloor && high >= min(s.baseMTU, limit)) {
		return false
	}
	s.avoidLow, s.avoidHigh, s.peerMTU = low, high, limit
	s.updateMTU()
	s.reschedule()
	return true
}

func (s *session) announceSizes() {
	b := be.AppendUint16(nil, uint16(s.avoidLow))
	b = be.AppendUint16(b, uint16(s.avoidHigh))
	s.declare(fieldSizes, be.AppendUint16(b, uint16(s.negotiatedMTU())))
}
