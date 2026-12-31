package tsubasa

import (
	"math"
	"time"

	"github.com/metacubex/randv2"
)

const (
	mtuFloor         = 508
	mtuFallback      = 1220
	mtuSteps         = 8
	mtuLossThreshold = 1.0 / 8
	mtuRetry         = 250 * time.Millisecond
	mtuRetryLimit    = 7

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
	repeated                    bool
	guesses                     int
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
	s.warming = false
	for i, p := range s.paths {
		if p == nil {
			continue
		}
		n := p.mtu.limit
		p.tx.limit = max(0, n-s.wire.prefixSize())
		if active&(1<<i) == 0 {
			continue
		}
		s.warming = s.warming || p.warmup > 0
		if n > 0 && (s.pathMTU == 0 || n < s.pathMTU) {
			s.pathMTU = n
		}
	}
	// The congestion window tracks what the path can carry even while
	// the QUIC look limits the size of packets being sent.
	size := s.deliveryMTU()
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
	// The report covering this train may itself have been lost. Once
	// the first probe falls out of the bitmap, repeat the train once.
	if r.waiting && !r.repeated && number >= r.probes[len(r.probes)-1].number && number-r.probes[0].number >= reportBitmapBits {
		r.waiting, r.repeated, r.due = false, true, now
		s.reschedule()
		return
	}
	passed, longer := r.received(number, bitmap)
	switch {
	case longer && !r.waiting, r.waiting && number >= r.probes[len(r.probes)-1].number:
		q.delivered(passed - s.wire.prefixSize())
		if r.decide(now, passed, s.maxWireSize(), q.all.loss()) {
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

// A round can span several reports. Keep the largest acknowledged size
// even after its bit leaves the receipt bitmap. A late success can reopen
// a search that already settled on a smaller limit.
func (r *pathMTU) received(number uint64, bitmap []byte) (passed int, longer bool) {
	var received [2]uint64
	if len(bitmap) >= reportBitmapSize {
		received = [2]uint64{be.Uint64(bitmap), be.Uint64(bitmap[8:])}
	}
	for i := range r.probes[:r.sentCount] {
		p := &r.probes[i]
		if !p.arrived {
			age := number - p.number
			if age >= reportBitmapBits || received[age/64]&(1<<(age%64)) == 0 {
				continue
			}
			p.arrived = true
			longer = longer || r.limit > 0 && p.size > r.limit
		}
		passed = max(passed, p.size)
	}
	return
}

// Losses below the largest success do not constrain the next search.
func (r *pathMTU) nextSize(passed int) (next int) {
	for _, p := range r.probes {
		if p.size > passed && (next == 0 || p.size < next) {
			next = p.size
		}
	}
	return
}

func (r *pathMTU) decide(now time.Time, passed, maxSize int, loss float64) bool {
	const (
		resolution = 8 // bytes
		recheck    = 30 * time.Second
		maxRest    = 10 * time.Minute
	)
	backoff := min(maxRest, 2*r.rest)
	if passed >= maxSize {
		*r = pathMTU{answered: now, rest: max(time.Second, backoff)}
		return false
	}

	r.waiting, r.repeated, r.due = false, false, now
	if passed == 0 {
		// Distinguish a transient outage from a change to the safe size.
		if r.confirmed != 0 {
			r.confirmed = 0
			return false
		}
		if r.low > mtuFloor {
			r.limit = max(mtuFloor, r.low/2)
			r.low, r.high, r.final = r.limit, r.nextSize(0), false
			return false
		}
	}
	if r.final && passed <= r.low {
		// Congestion can make a full queue look like a size limit. Don't
		// advertise it to the peer until we have a reliable measurement.
		if loss > mtuLossThreshold && r.guesses < mtuRetryLimit {
			r.rest = mtuRetry << r.guesses
			r.guesses++
			r.answered, r.due = now, now.Add(r.rest)
			return false
		}
		r.guesses = 0
		// Only the first confirmation requests a survey in the other direction.
		first := r.rest < recheck
		r.rest = max(recheck, backoff)
		r.answered, r.due = now, now.Add(r.rest)
		return first
	}

	r.limit = max(mtuFloor, passed)
	r.low, r.high, r.confirmed = r.limit, r.nextSize(passed), r.limit
	r.final = r.high-r.low <= resolution
	if r.final {
		r.high = maxSize
	}
	return false
}

// Each search step is bracketed by packets of the safe size. Request an
// immediate report on the last one, even if all longer packets are lost.
func (s *session) maintainMTU(now, next time.Time) time.Time {
	active := s.mtuPaths()
	for i, p := range s.paths {
		if p == nil || p.saveCredit() {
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
