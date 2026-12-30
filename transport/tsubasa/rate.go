package tsubasa

import (
	"time"

	"github.com/metacubex/randv2"
)

const (
	initialPackets = 32
	startupGain    = 2.885
	cycleRounds    = 8
	startupRounds  = 3
	startupGrowth  = 1.25
	rttRefresh     = 10 * time.Second
	probeStep      = 0.25
)

type rateMode byte

const (
	startup rateMode = iota
	drain
	probeBandwidth
	probeRTT
)

type rateSample struct {
	prior             uint64
	speed             float64
	trip, out, queue  time.Duration
	sent              time.Time
	limited, cruising bool
}

// Only rounds in which the application supplied enough data age the peak.
// A persistent queue ages it three times as fast.
type peakRate struct {
	samples [10]struct {
		round uint64
		rate  float64
	}
	index     uint64
	bandwidth float64
}

func (p *peakRate) add(rate float64) {
	sample := &p.samples[p.index%uint64(len(p.samples))]
	if sample.round != p.index || rate > sample.rate {
		sample.round, sample.rate = p.index, rate
	}
	p.bandwidth = 0
	for _, s := range p.samples {
		if p.index-s.round < uint64(len(p.samples)) {
			p.bandwidth = max(p.bandwidth, s.rate)
		}
	}
}

func (p *peakRate) reset(v float64) {
	*p = peakRate{index: p.index}
	p.add(v)
}

// Tunnel datagrams can share a path with streams without offering a byte
// backlog. Infer sustained demand from their frequency and queue growth.
type backgroundLoad struct {
	recent      float64
	sent, heard time.Time
	queue, base time.Duration
	growing     int
}

func (b *backgroundLoad) frequency(now time.Time) float64 {
	return b.recent * max(0., 1-now.Sub(b.sent).Seconds())
}

func (b *backgroundLoad) send(now time.Time) {
	b.recent, b.sent = b.frequency(now)+1, now
}

func (b *backgroundLoad) observe(now time.Time, queue, rtt time.Duration) {
	// A slowly rising floor follows propagation delay. Count only samples
	// above the noise floor, retaining the count during a partial drain.
	floor := min(b.base+now.Sub(b.heard)/8, queue)
	switch {
	case queue-floor <= rtt/50+2*time.Millisecond:
		b.growing = 0
	case b.queue <= queue:
		b.growing++
	}
	b.base, b.queue, b.heard = floor, queue, now
}

// pathRate is the delivery-rate controller for a single address pair.
// All changes, including pacing decisions made by a mux, hold session.mu.
type pathRate struct {
	peakRate
	rateLoss
	resume                             *rateResume
	background                         backgroundLoad
	mss                                int
	mode                               rateMode
	gain, windowGain                   float64
	filled, sampled, fed               bool
	minimum, allowance, shortest       time.Duration
	refreshed                          time.Time
	trip, reverse, tripMin, reverseMin time.Duration
	prevTrip                           time.Duration
	prevSend, lastNonFiller            time.Time

	rounds, roundEnd                 uint64
	roundStart                       time.Time
	roundDelay, roundQueue, standing time.Duration
	haveQueue                        bool
	peak, queuedPeak                 float64
	flat, queued                     int
	clockGap, clockJitter            time.Duration

	probeRound                                      uint64
	probeMinimum                                    time.Duration
	step                                            int
	stepStart, probeStart, probeEnd, sought, freeze time.Time
	extra                                           float64
	emptyFor, probeQueue                            time.Duration
	queues, drained                                 bool

	// Minimum queue in each third of the last fully paced round.
	watch, reduced time.Time
	period         time.Duration
	thirds         [3]time.Duration
	seen           byte
}

func (r *pathRate) init(mss int) {
	if mss <= 0 {
		mss = DefaultMTU
	}
	r.mss = mss
	r.extra = probeStep
	r.start()
}

func (r *pathRate) start() {
	r.mode, r.gain, r.windowGain = startup, startupGain, startupGain
}

func (r *pathRate) initial() int { return initialPackets * r.mss }

func (r *pathRate) bdpAt(gain float64) int {
	if r.minimum <= 0 || r.bandwidth <= 0 {
		return r.initial()
	}
	return int(gain * r.bandwidth * r.minimum.Seconds())
}

func (r *pathRate) bdp() int { return r.bdpAt(1) }

func (r *pathRate) reverseFlight() int {
	return int(r.bandwidth * r.reverse.Seconds() * r.compensation())
}

// The window covers the forward flight and bytes still waiting for a
// report on the reverse path. Only the forward flight has a packet floor.
func (r *pathRate) window() int {
	const (
		minPackets   = 4
		burstPackets = 3
	)
	factor := r.compensation()
	reverse := int(r.bandwidth * r.reverse.Seconds() * factor)
	floor := minPackets * r.mss
	switch {
	case r.mode == probeRTT:
		probe := r.bandwidth * r.shortest.Seconds() * r.windowGain
		return reverse + max(floor, int(probe*factor))
	case r.bandwidth <= 0:
		return reverse + r.initial()
	case !r.sampled:
		floor = r.initial()
	}

	var forward int
	switch {
	case r.mode == probeBandwidth && r.allowance > 0 && r.allowance < r.minimum:
		forward = int(r.bandwidth * (r.minimum + r.allowance).Seconds() * factor)
	default:
		// Round the target flight to bytes before compensating for loss.
		forward = int(float64(r.bdpAt(r.windowGain)) * factor)
		if r.mode == startup && r.minimum > 0 && r.trip > r.minimum {
			extra := (r.trip - r.minimum).Seconds() / r.minimum.Seconds()
			forward += r.bdpAt(extra)
		}
	}
	return reverse + max(floor, forward+burstPackets*r.mss)
}

func (r *pathRate) pace(srtt time.Duration) float64 {
	if srtt <= 0 {
		srtt = initialRTT
	}
	floor := float64(4*r.mss) / srtt.Seconds()
	if !r.filled || r.bandwidth == 0 {
		floor = max(floor, r.gain*float64(r.initial())/srtt.Seconds())
	}
	gain := r.gain
	if r.mode == probeBandwidth && gain == 1 && r.minimum > 0 && r.queues && r.ceiling == 0 {
		gain += min(probeStep, max(0., float64(r.tolerance()-r.standing)/float64(r.minimum)))
	}
	if r.mode != probeBandwidth || r.gain >= 1 {
		gain *= r.compensation()
	}
	return max(floor, r.bandwidth*.988*gain)
}

func (r *pathRate) tolerance() time.Duration { return r.clockGap + 2*r.clockJitter }

func (r *pathRate) pacingGap(gap time.Duration) {
	if r.clockGap == 0 {
		r.clockGap, r.clockJitter = gap, gap/2
		return
	}
	r.clockJitter += ((gap - r.clockGap).Abs() - r.clockJitter) / 4
	r.clockGap += (gap - r.clockGap) / 8
}

// Track the minimum queue in each third of the previous round. A sample
// sent outside normal pacing disqualifies the round from trend detection.
func (r *pathRate) recordQueue(elapsed, queue time.Duration) {
	if elapsed < 0 || elapsed >= r.period {
		return
	}
	slot := time.Duration(len(r.thirds)) * elapsed / r.period
	bit := byte(1 << slot)
	if r.seen&bit == 0 || r.thirds[slot] > queue {
		r.thirds[slot] = queue
		r.seen |= bit
	}
}

func (r *pathRate) observe(now time.Time, s rateSample) {
	if s.out <= 0 {
		return
	}
	// One-way clock offsets can make the measured forward delay exceed
	// the whole RTT. Only split the RTT for the flight calculation.
	forward := min(s.out, s.trip)
	back := s.trip - forward
	if r.tripMin != 0 {
		forward = min(r.tripMin, forward)
		back = min(r.reverseMin, back)
	}
	r.tripMin, r.reverseMin = forward, back
	if r.roundDelay == 0 {
		r.roundDelay = s.out
	} else {
		r.roundDelay = min(r.roundDelay, s.out)
	}

	queue := s.queue
	if r.haveQueue {
		queue = min(queue, r.roundQueue)
	}
	r.roundQueue, r.haveQueue = queue, true
	r.background.observe(now, s.queue, r.minimum)
	if r.period > 0 {
		if s.cruising {
			r.recordQueue(s.sent.Sub(r.watch), s.queue)
		} else {
			r.seen |= 1 << len(r.thirds)
		}
	}
	if r.mode == probeBandwidth && r.step < 2 {
		r.probeQueue = max(s.queue, r.probeQueue)
	}
}

func (r *pathRate) queueTrend(now time.Time) {
	if r.mode != probeBandwidth || r.seen != 1<<len(r.thirds)-1 || r.watch.Before(r.reduced) {
		return
	}
	a, b, c := r.thirds[0], r.thirds[1], r.thirds[2]
	slack := r.tolerance()
	if a > b+slack && b > c+slack && r.step >= 2 && r.probeEnd.IsZero() {
		r.probe(now)
		return
	}
	growth := min(max(b, slack)-max(a, slack), max(c, slack)-max(b, slack))
	if growth > 0 {
		ratio := 1 / (1 + 3*growth.Seconds()/r.period.Seconds())
		for i := range r.samples {
			r.samples[i].rate *= ratio
		}
		r.bandwidth *= ratio
		r.reduced = now
	}
}

func (r *pathRate) endRound(now time.Time, delivered uint64, limited bool) {
	r.rounds++
	r.roundEnd = delivered
	if r.fed {
		r.index++
		if r.haveQueue && r.roundQueue > r.tolerance() {
			r.index += 2
		}
		r.fed = false
	}
	if r.tripMin > 0 {
		r.trip, r.reverse, r.tripMin = r.tripMin, r.reverseMin, 0
	}
	elapsed := now.Sub(r.roundStart)
	last := r.lastSpeed
	r.lastSpeed = 0
	if !r.roundStart.IsZero() && elapsed > 0 {
		r.lastSpeed = r.roundBytes.received / elapsed.Seconds()
	}
	if !r.filled && !limited && !r.resuming() {
		if limit := r.resumeLimit(); limit > 0 && r.bandwidth >= .9*limit {
			r.filled = true
		} else if r.bandwidth >= startupGrowth*r.peak {
			r.peak, r.flat = r.bandwidth, 0
		} else {
			r.flat++
			r.filled = r.flat >= startupRounds
		}
	}
	if r.haveQueue {
		r.queueTrend(now)
		growth := r.roundQueue - r.standing
		if r.mode == startup && !r.resuming() && !limited &&
			growth > elapsed/2 && growth > r.minimum/4 && r.lastSpeed <= startupGrowth*last {
			r.filled = true
		}
		r.standing, r.haveQueue = r.roundQueue, false
	}
	if r.mode == startup && !r.filled && !r.resuming() && !limited && r.minimum > 0 && r.roundDelay > 0 {
		if r.roundDelay <= r.minimum+r.minimum/4+2*time.Millisecond {
			r.queued = 0
		} else {
			r.queued++
			if r.queued == 1 {
				r.queuedPeak = r.bandwidth
			}
			if r.queued >= startupRounds {
				r.filled = r.bandwidth <= startupGrowth*r.queuedPeak
				r.queued = 0
			}
		}
	}
	r.finishLossRound(last)
	if !r.roundStart.IsZero() {
		r.watch, r.period = r.roundStart, elapsed
	}
	r.seen, r.roundDelay, r.roundStart = 0, 0, now
}

func (r *pathRate) overfull(trip time.Duration) bool {
	return r.mode == probeBandwidth && trip > r.minimum+r.allowance+r.tolerance()
}

func (r *pathRate) update(now time.Time, delivered uint64, s rateSample, flight int) {
	flight -= r.reverseFlight()
	r.observe(now, s)
	if r.mode == startup && !r.filled && !r.resuming() {
		r.gain, r.windowGain = startupGain, startupGain
		if r.background.frequency(now) >= 15 {
			r.gain, r.windowGain, r.filled = 2, 2, r.background.growing >= 4
		}
	}
	if s.prior >= r.roundEnd {
		r.endRound(now, delivered, s.limited)
	}
	if s.speed > 0 && (!s.limited || s.speed > r.bandwidth) {
		if r.ceiling > 0 {
			s.speed = min(s.speed, r.ceiling)
		}
		r.add(s.speed)
		if !s.limited {
			r.fed, r.sampled = true, true
		}
	}
	if s.trip > 0 {
		trip := min(s.trip, s.out)
		if r.prevTrip > 0 && r.overfull(trip) {
			change := trip - r.prevTrip
			if change > (trip-r.minimum)/2 && change > 2*s.sent.Sub(r.prevSend) {
				r.minimum, r.refreshed = trip, now
			}
		}
		r.prevTrip, r.prevSend = trip, s.sent
		stale := now.Sub(r.refreshed) > rttRefresh && s.limited && r.mode != probeRTT
		switch {
		case trip <= r.minimum || r.minimum == 0 || stale:
			if r.minimum == 0 || trip > r.minimum || r.allowance > trip {
				r.allowance = trip
			}
			r.minimum, r.refreshed = trip, now
		case trip <= r.minimum+r.tolerance() && r.mode != probeRTT:
			r.refreshed = now
		}
		if r.mode == probeRTT && r.probeRound != 0 && (r.probeMinimum == 0 || trip < r.probeMinimum) {
			r.probeMinimum = trip
		}
	}
	switch r.mode {
	case startup:
		if r.filled {
			r.mode, r.gain, r.windowGain = drain, 1/startupGain, startupGain
			r.drained = false
			r.compareStart = !r.lossKnown && r.startBytes.loss() > 0 && r.queued == 0 && r.standing <= r.minimum/4 &&
				r.resumeLimit() == 0 && !r.resuming()
			r.queues = r.standing > r.tolerance()
		}
	case drain:
		if float64(flight) <= float64(r.bdp())*r.compensation() {
			r.drained = true
			if r.compareStart {
				r.gain = 1 - probeStep
			} else {
				r.cruise(now)
				if !s.limited && r.overfull(r.trip) {
					r.checkRTT(1)
				}
			}
		}
	case probeBandwidth:
		r.advance(now, s.sent, flight)
	case probeRTT:
		if r.probeRound == 0 {
			if flight <= r.window()-r.reverseFlight() {
				r.probeRound, r.roundEnd = r.rounds+1, delivered
			}
		} else if r.rounds >= r.probeRound {
			if r.probeMinimum > 0 {
				r.minimum = r.probeMinimum
			}
			r.trip, r.allowance, r.refreshed = r.minimum, r.minimum, now
			if r.filled {
				r.cruise(now)
			} else {
				r.start()
			}
		}
	}
	if r.mode != probeRTT && r.minimum > 0 && !now.Before(r.freeze) &&
		(now.Sub(r.refreshed) > rttRefresh || !s.limited && r.overfull(r.trip)) {
		r.checkRTT(.5)
	}
}

func (r *pathRate) checkRTT(gain float64) {
	r.mode, r.gain, r.windowGain = probeRTT, 1, gain
	r.probeRound, r.probeMinimum = 0, 0
}

func (r *pathRate) cruise(now time.Time) {
	r.mode, r.gain, r.windowGain = probeBandwidth, 1, 2
	r.step, r.stepStart = 2+randv2.IntN(cycleRounds-2), now
	r.beginCycle(false)
}

func (r *pathRate) probe(now time.Time) {
	r.beginCycle(true)
	r.probeStart, r.stepStart, r.step = now, now, 0
	r.gain = 1
	if !r.skip {
		r.gain += r.extra
	}
}

func (r *pathRate) advance(now, sent time.Time, flight int) {
	if now.Before(r.freeze) {
		r.step, r.gain, r.stepStart, r.probeEnd = max(2, r.step), 1, now, time.Time{}
		return
	}
	cycle := &r.cycles[r.cycle%uint64(len(r.cycles))]
	if !r.probeEnd.IsZero() && sent.After(r.probeEnd) {
		r.probeEnd = time.Time{}
		r.sought = time.Time{}
		if cycle.full {
			r.sought = r.probeStart
		}
		tolerance := r.tolerance()
		if !r.skip && r.ceiling == 0 && r.bandwidth > r.beforeSpeed*(1+r.extra/2) && max(r.standing, tolerance) <= max(r.beforeQueue, tolerance) {
			r.extra = min(2*r.extra, startupGain-1)
			cycle.full = false
			r.probe(now)
			return
		}
		r.extra = probeStep
	}
	elapsed := now.Sub(r.stepStart)
	if r.gain < 1 {
		if elapsed <= r.emptyFor && float64(flight) > float64(r.bdp())*r.compensation() {
			return
		}
	} else if elapsed <= r.minimum {
		return
	}
	if r.gain > 1 {
		r.probeEnd = now
	}
	if r.gain == 1 {
		cycle.duration += elapsed
	}
	r.step = (r.step + 1) % cycleRounds
	r.stepStart, r.gain = now, 1
	switch r.step {
	case 0:
		r.probe(now)
	case 1:
		if !r.skip {
			r.gain = max(1-r.extra, .25)
			r.emptyFor = time.Duration(float64(r.minimum) * r.extra / (1 - r.gain))
		}
	case 2:
		r.evaluateCycle(r.cycles[(r.cycle-1)%uint64(len(r.cycles))])
		if !r.skip {
			r.queues, r.probeQueue = r.probeQueue > r.tolerance(), 0
		}
	}
}
