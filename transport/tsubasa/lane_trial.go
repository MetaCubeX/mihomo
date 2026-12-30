package tsubasa

import (
	"math"
	"math/bits"
	"time"
)

const (
	delaySamples = 128
	trialPairs   = 8
	trialTimeout = 5 * time.Second
)

type delayPoint struct{ at, delay time.Duration }

type delayHistory struct {
	samples [delaySamples]delayPoint
	count   int
}

func (h *delayHistory) at(i int) delayPoint {
	return h.samples[i%len(h.samples)]
}

func (h *delayHistory) add(p delayPoint, step time.Duration) bool {
	if h.count != 0 {
		previous := h.at(h.count - 1)
		switch {
		case p.at < previous.at:
			h.count = 0 // receipt clock restarted
		case p.at-previous.at < step:
			return false
		}
	}
	h.samples[h.count%len(h.samples)] = p
	h.count++
	return true
}

// Match the receipt clocks by consuming all helper samples in one
// main-path interval before moving to the preceding interval. Discard
// samples outside the common time span.
func (l *lane) correlation(main *lane) (variable, shared bool) {
	const minPairs = 4
	h, ref := &l.history, &main.history
	if ref.count < 2 || h.count < minPairs {
		return false, false
	}
	first := max(0, h.count-delaySamples)
	i := h.count - 1
	var n, x, y, xx, xy, yy float64
	end := ref.at(ref.count - 1)
	for j := ref.count - 2; j >= max(0, ref.count-delaySamples) && i >= first; j-- {
		start := ref.at(j)
		for i >= first {
			p := h.at(i)
			if p.at < start.at {
				break
			}
			i--
			if p.at > end.at || start.at >= end.at {
				continue
			}
			// Interpolate the main delay, then center the two series
			// on their latest values to remove the clock offset.
			change := float64(end.delay-start.delay) * float64(p.at-start.at)
			delay := start.delay + time.Duration(change/float64(end.at-start.at))
			a, b := (delay - main.tx.out).Seconds(), (p.delay - l.tx.out).Seconds()
			n++
			x, y = x+a, y+b
			xx, xy, yy = xx+a*a, xy+a*b, yy+b*b
		}
		end = start
	}
	if n < minPairs {
		return false, false
	}
	vx := xx/n - x*x/(n*n)
	vy := yy/n - y*y/(n*n)
	cov := xy/n - x*y/(n*n)
	noise := max(trialTrip, main.tx.roundTrip.value()).Seconds() * trialShare / 2
	// A shared queue accounts for over half the combined variance.
	return math.Sqrt(vx) > noise, 4*cov > vx+vy
}

func (a *scheduler) compareQueues() {
	if a.main == nil || a.mask&(a.mask-1) == 0 {
		return
	}
	const historySpan = 4 * time.Second
	step := max(historySpan/delaySamples, a.main.tx.rtt/4)
	var updated bool
	for paths := a.mask; paths != 0; paths &= paths - 1 {
		l := a.lanes[bits.TrailingZeros16(paths)]
		p := delayPoint{l.tx.last.arrived, l.tx.out}
		updated = l.history.add(p, step) || updated
	}
	if !updated {
		return
	}
	for paths := a.mask &^ (1 << a.main.id); paths != 0; paths &= paths - 1 {
		l := a.lanes[bits.TrailingZeros16(paths)]
		l.variable, l.shared = l.correlation(a.main)
	}
}

// Only the coincident part of a standing queue is charged to a helper.
func (a *scheduler) sharedDelay(l *lane) time.Duration {
	if !l.shared || l == a.main {
		return 0
	}
	queue := l.tx.rate.standing
	main := a.main.tx.rate.standing
	noise := (queue - main).Abs() + l.tx.rate.tolerance()
	return min(queue, main) - noise
}

func (a *scheduler) share(l *lane) float64 {
	if !l.helper {
		return 1
	}
	delay := a.sharedDelay(l)
	if delay <= 0 {
		return 1
	}
	fraction := 4 * float64(delay) / float64(l.tx.roundTrip.value()+1)
	return max(minShare, 1-fraction)
}

// A pair compares replacing some main-path traffic with sending additional
// traffic. The candidate must improve aggregate throughput by more than half
// its contribution during the additional phase.
type trialPair struct {
	replacement, additional, candidate float64
}

type trialPath struct {
	lane     *lane
	boundary int
	bytes    uint64
	at       time.Duration
}

type laneTrial struct {
	candidate    *lane
	began, start time.Time
	duration     time.Duration
	extra        bool
	borrowed     int

	paths        []trialPath
	samples      [trialPairs]trialPair
	pairs, count int
	sum, squares float64
}

func (t *laneTrial) begin(now time.Time, a *scheduler) {
	// Restart the sampling grid after a disturbance. Completed pairs
	// remain in the running statistics. Only unfinished work is discarded.
	t.start, t.duration = now, trialTrip
	t.samples, t.pairs = [trialPairs]trialPair{}, 0
	t.paths = t.paths[:0]
	for paths := a.mask; paths != 0; paths &= paths - 1 {
		l := a.lanes[bits.TrailingZeros16(paths)]
		if l == a.main || l == t.candidate || l.helper {
			t.duration = max(t.duration, l.tx.roundTrip.value())
			t.paths = append(t.paths, trialPath{lane: l, boundary: -1})
		}
	}
}

// A report closes all intervals up to the oldest outstanding send. If
// several boundaries passed without a new report, only the first interval
// gets a rate sample. The others would have identical receipt timestamps.
func (t *laneTrial) sample(p *trialPath, now time.Time) int {
	q := &p.lane.tx
	if first := q.sinceSent(p.lane.epoch); !first.IsZero() && first.Before(now) {
		now = first
	}
	if now.Before(t.start) {
		return p.boundary
	}
	end := int(min(now.Sub(t.start)/t.duration, 2*trialPairs))
	if end <= p.boundary {
		return p.boundary
	}
	if p.boundary >= 0 && q.last.arrived > p.at {
		rate := float64(q.last.bytes-p.bytes) / (q.last.arrived - p.at).Seconds()
		pair := &t.samples[p.boundary/2]
		if p.boundary%2 == 0 {
			pair.replacement += rate
		} else {
			pair.additional += rate
			if p.lane == t.candidate {
				pair.candidate = rate
			}
		}
	}
	p.boundary, p.bytes, p.at = end, q.last.bytes, q.last.arrived
	return end
}

func (t *laneTrial) collect(now time.Time) {
	t.extra = now.Sub(t.start)/t.duration%2 == 1
	complete := trialPairs
	for i := range t.paths {
		complete = min(complete, t.sample(&t.paths[i], now)/2)
	}
	for t.pairs < complete && t.count < trialPairs {
		pair := t.samples[t.pairs]
		gain := pair.additional - pair.replacement - pair.candidate/2
		t.pairs++
		t.count++
		t.sum += gain
		t.squares += gain * gain
	}
}

// Decide when the confidence interval for the paired gain excludes zero.
// The margin starts at three standard errors for two pairs and narrows
// toward one as more pairs arrive.
func (t *laneTrial) result() int {
	if t.count < 2 {
		return 0
	}
	n := float64(t.count)
	signal := math.Abs(t.sum) / n
	variance := max(0., t.squares/n-signal*signal)
	uncertainty := math.Sqrt(variance / (n - 1))
	if signal > (1+2/(n-1))*uncertainty {
		return int(math.Copysign(1, t.sum))
	}
	return 0
}

func (a *scheduler) trying(l *lane) bool {
	return a.trial != nil && a.trial.candidate == l
}

func (a *scheduler) finishTrial() {
	if a.trial != nil {
		a.trial = nil
		// Membership can change while the scheduler is replacing lanes.
		for _, l := range a.lanes {
			if l != nil {
				l.tx.rate.freeze = time.Time{}
			}
		}
	}
}

func (l *lane) backOff(now time.Time) {
	const (
		firstRetry = 10 * time.Second
		lastRetry  = 10 * time.Minute
	)
	l.helper, l.pinned = false, time.Time{}
	l.backoff = max(firstRetry, min(lastRetry, 2*l.backoff))
	l.retry = now.Add(l.backoff)
}

func (a *scheduler) candidate(now time.Time, independent bool) *lane {
	var pick laneChoice
	for paths := a.mask &^ (1 << a.main.id); paths != 0; paths &= paths - 1 {
		l := a.lanes[bits.TrailingZeros16(paths)]
		if l.helper || l.doubtful || l.retry.After(now) {
			continue
		}
		if !independent || l.variable && !l.shared {
			pick.consider(l, l.tx.low.value())
		}
	}
	return pick.lane
}

// When the trial fails, repay the traffic that was sent above the main
// path's budget. A promoted helper can start its own bandwidth search.
func (a *scheduler) verdict(accept bool, now time.Time) {
	t := a.trial
	l := t.candidate
	a.finishTrial()
	if !accept {
		main := a.main
		main.pace(t.borrowed, main.tx.rate.pace(main.tx.rtt), now)
		l.backOff(now)
		return
	}
	l.helper = true
	r := &l.tx.rate
	if r.mode == probeRTT || r.bandwidth <= 0 {
		return
	}
	if r.mode != probeBandwidth {
		r.filled = true
		r.cruise(now)
	}
	r.extra = 1
	r.probe(now)
}

func (a *scheduler) advanceTrial(now time.Time, steady bool) {
	t := a.trial
	l := t.candidate
	if decision := t.result(); decision != 0 {
		a.verdict(decision > 0, now)
		return
	}
	if t.count >= trialPairs || now.Sub(t.began) > trialTimeout {
		useful := t.sum > 0 || !l.shared && l.tx.rate.bandwidth > 0
		a.verdict(useful, now)
		return
	}
	if !steady {
		t.start, t.extra = time.Time{}, false
		return
	}
	if !t.start.IsZero() {
		t.collect(now)
		return
	}
	// First displace main-path traffic until both paths have outstanding
	// sends from this trial and the helper can sustain its offered share.
	main := a.main
	r := &l.tx.rate
	if r.mode != probeBandwidth && (r.filled || r.pace(l.tx.rtt) < main.tx.rate.bandwidth*trialShare) {
		return
	}
	if l.tx.sinceSent(l.epoch).Before(t.began) || main.tx.sinceSent(main.epoch).Before(t.began) {
		return
	}
	t.begin(now, a)
}

// Retain the current round's slot count when a pinned helper is retired.
// Another path can take the slot on the next scheduling turn.
func (a *scheduler) helpers(now time.Time) (int, bool) {
	main := a.main
	main.pinned = time.Time{}
	_, late := main.reportWait(now)
	steady := late == 0 && main.tx.rate.mode == probeBandwidth
	used := 1
	for paths := a.mask &^ (1 << main.id); paths != 0; paths &= paths - 1 {
		l := a.lanes[bits.TrailingZeros16(paths)]
		if !l.helper {
			continue
		}
		used++
		steady = steady && l.tx.rate.mode == probeBandwidth
		if a.share(l) > minShare {
			l.pinned = time.Time{}
		} else if l.pinned.IsZero() {
			l.pinned = now
		} else if now.Sub(l.pinned) > cycleRounds*l.tx.rtt {
			if main.next.Before(now) {
				main.next = now
			}
			main.next = main.next.Add(a.sharedDelay(l))
			l.backOff(now)
		}
	}
	return used, steady
}

func (a *scheduler) widen(now time.Time, backlog int, full bool) {
	main := a.main
	if !full && main.finish(backlog) <= startupRounds*main.tx.rtt {
		a.longSince = time.Time{}
		a.finishTrial()
		return
	}
	if a.longSince.IsZero() {
		a.longSince = now
	}
	if a.mask&(a.mask-1) == 0 {
		a.finishTrial()
		return
	}

	used, steady := a.helpers(now)
	for ; used < a.spread; used++ {
		l := a.candidate(now, true)
		if l == nil {
			break
		}
		a.finishTrial()
		l.helper, steady = true, false
	}

	r := &main.tx.rate
	switch {
	case a.trial != nil:
		a.advanceTrial(now, steady)
	case !steady || used >= a.spread:
		return
	case r.ceiling == 0 && !r.sought.After(a.longSince):
		// Give the main path a chance to grow before adding traffic.
		if r.step >= 2 && r.probeEnd.IsZero() {
			r.failed = 0
			r.probe(now)
		}
		return
	default:
		if l := a.candidate(now, false); l != nil {
			a.trial = &laneTrial{candidate: l, began: now}
		}
	}

	// Keep bandwidth probes out of both halves of the comparison.
	if t := a.trial; t != nil {
		for paths := a.mask; paths != 0; paths &= paths - 1 {
			l := a.lanes[bits.TrailingZeros16(paths)]
			if l == main || l.helper || l == t.candidate {
				l.tx.rate.freeze = now.Add(2 * max(t.duration, l.tx.rtt))
			}
		}
	}
}
