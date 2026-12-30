package tsubasa

import (
	"math"
	"time"
)

const (
	delaySamples = 128
	trialPairs   = 8
)

type delayPoint struct{ at, delay time.Duration }

type delayHistory struct {
	samples [delaySamples]delayPoint
	count   int
}

func (h *delayHistory) at(n int) delayPoint { return h.samples[n%len(h.samples)] }

func (h *delayHistory) add(p delayPoint, step time.Duration) bool {
	if h.count > 0 {
		gap := p.at - h.at(h.count-1).at
		if gap < 0 {
			h.count = 0
		} else if gap < step {
			return false
		}
	}
	h.samples[h.count%len(h.samples)] = p
	h.count++
	return true
}

// Interpolate the main path's delay at the other path's receipt times.
// Four matched observations are needed. A common bottleneck accounts for
// over half the combined variance of both signals.
func (l *lane) correlation(main *lane) (variable, shared bool) {
	h, ref := &l.history, &main.history
	var n, x, y, xx, yy, xy float64
	low := max(0, ref.count-delaySamples)
	j := ref.count - 2
	for i := h.count - 1; i >= max(0, h.count-delaySamples); i-- {
		p := h.at(i)
		for j >= low && ref.at(j).at > p.at {
			j--
		}
		if j < low {
			break
		}
		a, b := ref.at(j), ref.at(j+1)
		if b.at < p.at || b.at <= a.at {
			continue
		}
		d := a.delay + time.Duration(float64(b.delay-a.delay)*float64(p.at-a.at)/float64(b.at-a.at))
		u, v := (d - main.tx.out).Seconds(), (p.delay - l.tx.out).Seconds()
		n++
		x += u
		y += v
		xx += u * u
		yy += v * v
		xy += u * v
	}
	if n < 4 {
		return false, false
	}
	vx, vy := xx/n-x*x/(n*n), yy/n-y*y/(n*n)
	covariance := xy/n - x*y/(n*n)
	return math.Sqrt(vx) > max(main.tx.roundTrip.value(), trialTrip).Seconds()*trialShare/2, 4*covariance > vx+vy
}

func (a *scheduler) compareQueues() {
	if a.main == nil || a.mask&(a.mask-1) == 0 {
		return
	}
	step := max(a.main.tx.rtt/4, 4*time.Second/delaySamples)
	changed := false
	for _, l := range a.lanes {
		if l != nil && l.history.add(delayPoint{l.tx.last.arrived, l.tx.out}, step) {
			changed = true
		}
	}
	if changed {
		for _, l := range a.lanes {
			if l != nil && l != a.main {
				l.variable, l.shared = l.correlation(a.main)
			}
		}
	}
}

func (a *scheduler) sharedDelay(l *lane) time.Duration {
	if !l.shared || l == a.main {
		return 0
	}
	x, y := l.tx.rate.standing, a.main.tx.rate.standing
	return min(x, y) - (x - y).Abs() - l.tx.rate.tolerance()
}

func (a *scheduler) share(l *lane) float64 {
	if !l.helper || l == a.main {
		return 1
	}
	return min(1., max(minShare, 1-4*float64(a.sharedDelay(l))/float64(l.tx.roundTrip.value()+1)))
}

// An uncertain helper first substitutes for part of the main stream. Then
// alternate one RTT of substitution and one RTT of additional traffic.
// Measure the change in aggregate delivery, not the helper's throughput.
type laneTrial struct {
	candidate    *lane
	began, start time.Time
	duration     time.Duration
	extra        bool
	borrowed     int
	paths        []trialPath
	samples      [2 * trialPairs]struct{ total, added float64 }
	pairs, count int
	sum, squares float64
}

type trialPath struct {
	lane     *lane
	sampled  int
	received uint64
	at       time.Duration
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

func (a *scheduler) trying(l *lane) bool { return a.trial != nil && a.trial.candidate == l }

func (a *scheduler) finishTrial() {
	if a.trial == nil {
		return
	}
	for _, l := range a.lanes {
		if l != nil {
			l.tx.rate.freeze = time.Time{}
		}
	}
	a.trial = nil
}

func (l *lane) backOff(now time.Time) {
	l.helper = false
	l.pinned = time.Time{}
	l.backoff = min(10*time.Minute, max(10*time.Second, l.backoff*2))
	l.retry = now.Add(l.backoff)
}

func (a *scheduler) candidate(now time.Time, independent bool) *lane {
	var best *lane
	for _, l := range a.lanes {
		if l == nil || l == a.main || l.doubtful || l.helper || now.Before(l.retry) {
			continue
		}
		if independent && (!l.variable || l.shared) {
			continue
		}
		if best == nil || l.tx.low.value() < best.tx.low.value() {
			best = l
		}
	}
	return best
}

func (a *scheduler) verdict(accept bool, now time.Time) {
	t := a.trial
	l := t.candidate
	if accept {
		l.helper = true
		r := &l.tx.rate
		if r.bandwidth > 0 && r.mode != probeRTT {
			if r.mode != probeBandwidth {
				r.filled = true
				r.cruise(now)
			}
			r.extra = 1
			r.probe(now)
		}
	} else {
		a.main.pace(t.borrowed, a.main.tx.rate.pace(a.main.tx.rtt), now)
		l.backOff(now)
	}
	a.finishTrial()
}

func (a *scheduler) startPairs(now time.Time) {
	t := a.trial
	t.start, t.duration, t.pairs = now, trialTrip, 0
	t.paths = t.paths[:0]
	for i := range t.samples {
		t.samples[i].total, t.samples[i].added = 0, 0
	}
	for _, l := range a.lanes {
		if l != nil && (l == a.main || l.helper || l == t.candidate) {
			t.paths = append(t.paths, trialPath{lane: l})
			t.duration = max(t.duration, l.tx.roundTrip.value())
		}
	}
}

func (t *laneTrial) collect(now time.Time) {
	complete := len(t.samples)
	for i := range t.paths {
		p := &t.paths[i]
		q := &p.lane.tx
		pending := q.sinceSent(p.lane.epoch)
		for p.sampled <= len(t.samples) {
			end := t.start.Add(time.Duration(p.sampled) * t.duration)
			if now.Before(end) || !pending.IsZero() && pending.Before(end) {
				break
			}
			if p.sampled > 0 && q.last.arrived > p.at {
				sample := &t.samples[p.sampled-1]
				rate := float64(q.last.bytes-p.received) / (q.last.arrived - p.at).Seconds()
				sample.total += rate
				if p.lane == t.candidate {
					sample.added = rate
				}
			}
			p.received, p.at = q.last.bytes, q.last.arrived
			p.sampled++
		}
		complete = min(complete, p.sampled-1)
	}
	for t.pairs < complete/2 && t.count < trialPairs {
		base, extra := t.samples[2*t.pairs], t.samples[2*t.pairs+1]
		gain := extra.total - base.total - extra.added/2
		t.sum += gain
		t.squares += gain * gain
		t.count++
		t.pairs++
	}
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
	_, late := main.reportWait(now)
	steady := late == 0
	used := 0
	for _, l := range a.lanes {
		if l == nil || l != main && !l.helper {
			continue
		}
		used++
		steady = steady && l.tx.rate.mode == probeBandwidth
		switch {
		case a.share(l) > minShare:
			l.pinned = time.Time{}
		case l.pinned.IsZero():
			l.pinned = now
		case now.Sub(l.pinned) > cycleRounds*l.tx.rtt:
			if main.next.Before(now) {
				main.next = now
			}
			main.next = main.next.Add(a.sharedDelay(l))
			l.backOff(now)
		}
	}
	for used < a.spread {
		l := a.candidate(now, true)
		if l == nil {
			break
		}
		a.finishTrial()
		l.helper = true
		steady = false
		used++
	}
	r := &main.tx.rate
	if t := a.trial; t == nil {
		if !steady || used >= a.spread {
			return
		}
		if !r.sought.After(a.longSince) && r.ceiling == 0 {
			if r.step >= 2 && r.probeEnd.IsZero() {
				r.failed = 0
				r.probe(now)
			}
		} else if l := a.candidate(now, false); l != nil {
			a.trial = &laneTrial{candidate: l, began: now}
		}
	} else {
		l := t.candidate
		switch result := t.result(); {
		case result != 0:
			a.verdict(result > 0, now)
		case t.count >= trialPairs || now.Sub(t.began) > 5*time.Second:
			a.verdict(t.sum > 0 || !l.shared && l.tx.rate.bandwidth > 0, now)
		case !steady:
			t.start, t.extra = time.Time{}, false
		case !t.start.IsZero():
			t.extra = now.Sub(t.start)/t.duration%2 == 1
			t.collect(now)
		case (l.tx.rate.mode == probeBandwidth || !l.tx.rate.filled && l.tx.rate.pace(l.tx.rtt) >= r.bandwidth*trialShare) &&
			!l.tx.sinceSent(l.epoch).Before(t.began) && !main.tx.sinceSent(main.epoch).Before(t.began):
			a.startPairs(now)
		}
	}
	if t := a.trial; t != nil {
		for _, l := range a.lanes {
			if l != nil && (l == main || l.helper || l == t.candidate) {
				l.tx.rate.freeze = now.Add(2 * max(l.tx.rtt, t.duration))
			}
		}
	}
}
