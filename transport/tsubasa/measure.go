package tsubasa

import (
	"math"
	"net/netip"
	"time"
)

// Go 1.20 has no built-in min or max.
type number interface {
	~int | ~int64 | ~uint32 | ~uint64 | ~float64
}

func min[T number](a, b T) T {
	if b < a {
		return b
	}
	return a
}

func max[T number](a, b T) T {
	if b > a {
		return b
	}
	return a
}

const (
	lossLifetime = 15 * time.Second
	knownSamples = 50
	joinSamples  = 60
	judgeSamples = 800
	initialRTT   = 300 * time.Millisecond
)

// Counts are fractional after aging. Keep the unaged packet count separately
// so a path that was measured under load stays eligible after a pause.
type delivery struct {
	sent, received float64
}

func (d delivery) loss() float64 {
	if d.sent == 0 {
		return 0
	}
	return max(0., min(1., 1-d.received/d.sent))
}

func (d *delivery) add(n, got, weight float64) {
	d.sent = d.sent*weight + n
	d.received = d.received*weight + got
}

func (d *delivery) late(n float64) {
	d.received += min(n, max(0., d.sent-d.received))
}

type inputLoss struct {
	delivery
	at                     time.Time
	high, packets, counted uint64
}

func (l *inputLoss) record(high, packets uint64, now time.Time) {
	decay := 1.
	if dt := now.Sub(l.at); dt > lossLifetime/1000 {
		decay = math.Exp(-dt.Seconds() / lossLifetime.Seconds())
		l.at = now
	}
	if l.packets != 0 && high >= l.high && packets >= l.packets {
		n := high - l.high
		l.counted += n
		l.add(float64(n), float64(packets-l.packets), decay)
	}
	l.high, l.packets = high, packets
}

// Two adjacent time buckets retain a minimum for one to two intervals.
type delayMin struct {
	start             time.Time
	current, previous time.Duration
	valid             bool
}

func (m *delayMin) record(now time.Time, interval, d time.Duration) time.Duration {
	switch {
	case m.start.IsZero():
		m.start, m.current = now, d
	case now.Sub(m.start) > interval:
		m.previous, m.valid = m.current, true
		m.start, m.current = now, d
	case d < m.current:
		m.current = d
	}
	return m.value()
}

func (m *delayMin) value() time.Duration {
	if m.valid {
		return min(m.previous, m.current)
	}
	return m.current
}

type deliverySample struct {
	number, packets, bytes uint64
	arrived, hold          time.Duration
}

// All paths use the same local time origin. Subtracting the peer's receipt
// timestamp from a wall clock would make a local clock step look like a
// change of route.
type sendRecord struct {
	number, total           uint64
	at                      time.Duration
	size                    int
	stream, pushed, limited bool
	phase, cycle            byte
	baseline                uint64
	sentAt, receivedAt      time.Duration
	clocked                 bool
}

type pathQuality struct {
	records               []sendRecord
	first, next           uint64
	sentBytes, ackedBytes uint64
	oldest                uint64 // first outstanding stream packet, plus one
	last                  deliverySample
	lastSent              time.Duration
	reported, retag       bool
	heard                 time.Time

	rtt, deviation, queue, out    time.Duration
	measured                      bool
	roundTrip, minimum, low, high delayMin

	all, normal, unforced  delivery
	since                  [maxPaths]delivery
	counted, missing, late uint64
	aged                   time.Time
	packetSizes
	offered      bool
	limitedUntil uint64
	rate         pathRate
}

func (q *pathQuality) flight() int {
	return int(q.sentBytes - q.ackedBytes)
}

func (q *pathQuality) record(n uint64) *sendRecord {
	if len(q.records) == 0 {
		return nil
	}
	r := &q.records[n%uint64(len(q.records))]
	if r.size == 0 || r.number != n {
		return nil
	}
	return r
}

func (q *pathQuality) sent(n uint64, size int, at time.Duration, now time.Time, stream, filler bool) {
	if q.records == nil {
		q.records = make([]sendRecord, 64)
	}
	if q.next == 0 {
		q.first = n
	}
	// Keep reports for a full flight without reserving a large send ring
	// on a socket that only carries occasional probes.
	if old := q.recordAtSlot(n); old.size != 0 && (!q.reported || old.number >= q.last.number) && len(q.records) < 16384 {
		grown := make([]sendRecord, 2*len(q.records))
		for _, r := range q.records {
			if r.size != 0 {
				grown[r.number%uint64(len(grown))] = r
			}
		}
		q.records = grown
	}
	idle := q.flight() == 0
	rate := &q.rate
	incidental := !stream && !filler
	alone := incidental && rate.background.growing < 4
	if incidental {
		rate.background.send(now)
	}
	frozen := now.Before(rate.freeze)
	limited := filler || alone || q.limitedUntil > 0 || frozen || rate.mode == probeRTT
	phase, cycle := rate.tag(limited, filler, frozen, now, size, q.rtt, idle)
	r := sendRecord{
		number: n, size: size, at: at, stream: stream && !filler, limited: limited, phase: phase, cycle: cycle,
		pushed:   frozen || q.offered && !alone && q.limitedUntil == 0 && !idle && rate.phase(false) > 1,
		baseline: q.last.bytes, sentAt: q.lastSent, receivedAt: q.last.arrived, clocked: q.reported,
	}
	if idle {
		r.sentAt = at
		r.receivedAt = at + q.minimum.value()
		r.clocked = q.measured
	} else if prev := q.record(q.next - 1); !q.retag && prev != nil && prev.limited == limited &&
		prev.pushed == r.pushed && prev.phase == phase && prev.cycle == cycle {
		// An idle burst starts its own delivery interval. Carry that start
		// through the burst until feedback or a change in sending conditions.
		r.sentAt, r.receivedAt, r.clocked = prev.sentAt, prev.receivedAt, prev.clocked
	}
	q.retag = false
	if !filler {
		q.sentBytes += uint64(size)
	}
	if r.stream && q.oldest == 0 {
		q.oldest = n + 1
	}
	r.total = q.sentBytes
	*q.recordAtSlot(n) = r
	q.next = n + 1
}

func (q *pathQuality) recordAtSlot(n uint64) *sendRecord {
	return &q.records[n%uint64(len(q.records))]
}

func (q *pathQuality) sinceSent(epoch time.Time) time.Time {
	if q.oldest != 0 {
		if r := q.record(q.oldest - 1); r != nil {
			return epoch.Add(r.at)
		}
	}
	return time.Time{}
}

func (q *pathQuality) offer(waiting int) {
	q.offered = true
	n := q.flight()
	r := &q.rate
	if r.bandwidth > 0 && n+waiting < r.bdp()+r.reverseFlight() || r.bandwidth == 0 && waiting < r.mss && n < r.window() {
		q.limitedUntil = max(q.limitedUntil, q.last.bytes+uint64(n+waiting)+1)
	}
}

func (q *pathQuality) dry() {
	q.limitedUntil = q.last.bytes + uint64(q.flight()) + 1
}

func (q *pathQuality) timeSample(now, epoch time.Time, a deliverySample, r *sendRecord) rateSample {
	var sample rateSample
	if r == nil {
		return sample
	}
	sample.sent = epoch.Add(r.at)
	trip := max(now.Sub(sample.sent)-a.hold, time.Microsecond)
	delay := a.arrived - r.at
	weight := 1.
	if q.measured {
		q.deviation = (3*q.deviation + (q.rtt - trip).Abs()) / 4
		q.rtt = (7*q.rtt + trip) / 8
		weight = min(1., max(.25, 8*float64(now.Sub(q.heard))/float64(q.rtt)))
	} else {
		q.rtt, q.deviation, q.measured = trip, trip/2, true
	}
	q.out += time.Duration(weight * float64(delay-q.out))
	const minDelayWindow = 10 * time.Second
	q.queue = delay - q.minimum.record(now, minDelayWindow, delay)
	window := max(time.Second, cycleRounds*q.rtt)
	q.low.record(now, window, delay)
	q.high.record(now, window, -delay)
	least := trip
	if !q.roundTrip.start.IsZero() {
		least = min(least, q.roundTrip.value())
	}
	q.rate.shortest = q.roundTrip.record(now, minDelayWindow, trip)
	sample.trip, sample.out, sample.queue = trip, least+q.queue, q.queue
	if q.rate.resuming() {
		q.rate.resume.longest = max(q.rate.resume.longest, sample.out)
	}
	sample.prior, sample.limited, sample.cruising = r.baseline, r.limited, r.phase == atRate
	elapsed := now.Sub(epoch) - r.sentAt
	if r.clocked {
		elapsed = a.arrived - r.receivedAt
	}
	elapsed = max(elapsed, r.at-r.sentAt)
	if elapsed > 0 && a.bytes > r.baseline {
		floor := q.rate.minimum
		if floor <= 0 {
			floor = time.Millisecond
		}
		sample.speed = float64(a.bytes-r.baseline) / max(elapsed, floor/2).Seconds()
	}
	return sample
}

// Keep loss from rate probes out of comparisons between paths. The peer
// reports cumulative totals, so a delayed packet can correct an earlier gap.
func (q *pathQuality) account(a deliverySample, now time.Time, outage bool) {
	n, got := a.number-q.last.number, a.packets-q.last.packets
	if n == 0 && !outage {
		q.late += got
		q.all.late(float64(got))
		q.normal.late(float64(got))
		for i := range q.since {
			q.since[i].late(float64(got))
		}
		return
	}
	decay := math.Exp(-now.Sub(q.aged).Seconds() / lossLifetime.Seconds())
	q.aged = now
	if outage {
		n, got = 0, 0
	}
	owed := q.late
	arrived := min(n, got+owed)
	q.late += got - arrived
	unforced := n
	q.suspect = 0
	if n > 0 {
		var sizes sizeBatch
		previous := time.Duration(-1)
		if r := q.record(q.last.number); q.reported && r != nil {
			previous = r.at + q.last.hold + q.deviation
		}
		total := n
		var oversized uint64
		if q.limit > 0 {
			for j := min(n, uint64(len(q.records))); j > 0; j-- {
				if r := q.record(a.number + 1 - j); r != nil && r.size > q.limit {
					oversized++
				}
			}
			n -= min(oversized, n-arrived)
		}
		ratio := float64(arrived) / float64(max(n, 1))
		var phase, cycle byte
		var bytes int
		for j := min(total, uint64(len(q.records))); j > 0; j-- {
			if r := q.record(a.number + 1 - j); r != nil {
				sizes.add(r.size, r.at <= previous)
				if q.limit > 0 && r.size > q.limit {
					unforced--
					continue
				}
				if r.pushed {
					unforced--
				}
				if bytes > 0 && (r.phase != phase || r.cycle != cycle) {
					q.rate.count(phase, cycle, float64(bytes), ratio)
					bytes = 0
				}
				phase, cycle = r.phase, r.cycle
				bytes += r.size
			}
		}
		if bytes > 0 {
			q.rate.count(phase, cycle, float64(bytes), ratio)
		}
		q.checkSizes(&sizes, total, got, owed, int(a.bytes-q.last.bytes))
	}
	q.counted += n
	q.missing += n - arrived
	q.all.add(float64(n), float64(got), decay)
	received := float64(got) * float64(unforced) / float64(max(n, 1))
	q.normal.add(float64(unforced), received, decay)
	q.unforced.add(float64(unforced), received, 1)
	for i := range q.since {
		q.since[i].add(float64(unforced), received, decay)
	}
}

func (s *session) feedback(v []byte, now time.Time) {
	if len(v) < pathReportBodySize || v[0] >= maxPaths {
		return
	}
	r := cursor{b: v}
	id := r.u8()
	p := s.paths[id]
	counter := r.u64()
	if p == nil || counter>>packetNumberBits != s.wire.keys.phase>>packetNumberBits|uint64(id) {
		return
	}
	q := &p.tx
	a := deliverySample{
		number:  counter & (numberLimit - 1),
		packets: r.u64(),
		bytes:   r.u64(),
		arrived: time.Duration(r.u64()) * time.Microsecond,
		hold:    time.Duration(r.u32()) * time.Microsecond,
	}
	if a.number < q.first || a.number >= q.next || a.packets == 0 || a.packets > a.number+1 ||
		a.bytes > (a.number+1)*maxPacketSize || a.bytes < q.last.bytes ||
		q.reported && (a.number < q.last.number || a.packets < q.last.packets) {
		return
	}
	outage := p.checkDead(now)
	if outage && q.rate.resuming() {
		q.rate.retreat(q.rate.bandwidth / 2)
	}
	var sample rateSample
	advanced := !q.reported || a.number > q.last.number
	if advanced && a.hold < math.MaxUint32*time.Microsecond {
		record := q.record(a.number)
		sample = q.timeSample(now, s.epoch, a, record)
		if record != nil {
			q.ackedBytes = record.total
			q.lastSent = record.at
			// Use the measured round trip, including its one-microsecond
			// floor. The next send can share this clock tick with the ACK.
			if at := now.Add(-sample.trip - a.hold); at.After(s.arrived) {
				s.arrived = at
			}
		}
		q.oldest = 0
		if q.flight() > 0 {
			start := q.next - min(q.next-a.number-1, uint64(len(q.records)))
			for n := start; n < q.next; n++ {
				if r := q.record(n); r != nil && r.stream {
					q.oldest = n + 1
					break
				}
			}
		}
	}
	if a.bytes > q.limitedUntil {
		q.limitedUntil = 0
	}
	q.account(a, now, outage || !q.reported && q.first > 0)
	if r := q.rate.resume; s.server != nil && r != nil && r.stage == resumeRejected && r.key.IsValid() {
		s.identity.memory.forget(r)
		r.key = netip.Prefix{}
	}
	s.checkMTU(p, a.number, r.b, now)
	if s.along != nil && s.along.paths[id] != nil {
		var bitmap [2]uint64
		if len(r.b) >= reportBitmapSize {
			bitmap = [2]uint64{r.u64(), r.u64()}
		}
		s.along.paths[id].report(a.number, bitmap, sample.queue, now)
	}
	if advanced || a.bytes > q.last.bytes {
		q.rate.update(now, a.bytes, sample, q.flight())
	}
	if a.bytes > q.last.bytes {
		for _, m := range s.muxes {
			if m.lanes[id] != nil && m.tx.backoff != 0 {
				m.tx.backoff = 0
				s.reschedule()
			}
		}
	}
	wasNew := !q.reported || outage
	q.last, q.reported, q.retag, q.heard = a, true, true, now
	p.probing = pathProbe{reportedAt: now}
	p.dead, p.mute = false, false
	if s.plan != nil && s.plan.renew != nil && s.answeredAgain(s.plan.renew, now) {
		s.plan.renew.cancel()
	}
	if wasNew {
		s.pathChanged()
	}
	s.evaluate(now)
	if s.streamWaiting {
		s.reschedule()
	}
}
