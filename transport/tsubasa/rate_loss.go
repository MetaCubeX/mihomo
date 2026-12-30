package tsubasa

import (
	"math"
	"time"
)

const (
	belowRate = iota
	atRate
	aboveRate
	ignoreRate
	resumeRate
	lossAlarm = 5e-4
)

type gainCycle struct {
	id       uint64
	full     bool
	duration time.Duration
	phases   [3]delivery
}

// Compare losses below, at and above the current rate. Compensating for
// random losses helps a radio link but overloads a rate-limited one.
type rateLoss struct {
	roundBytes, priorBytes, startBytes delivery
	lastSpeed                          float64
	excessive                          int
	compareStart                       bool
	lowLoss                            float64
	lossKnown, congested               bool
	history                            [2]delivery
	recent                             delivery
	periods                            int
	mean, variance                     float64

	cycles              [4]gainCycle
	cycle, resetAt      uint64
	skip                bool
	beforeSpeed         float64
	beforeQueue         time.Duration
	totals              [3]delivery
	duration, weight    float64
	ceiling, raise      float64
	raised              bool
	failed, clean, wait int
}

func (r *pathRate) phase(limited bool) byte {
	switch {
	case limited && r.mode != startup && r.gain <= 1, r.mode == drain && r.drained:
		return belowRate
	case r.mode != probeBandwidth:
		return ignoreRate
	case r.gain < 1:
		return belowRate
	case r.gain > 1:
		return aboveRate
	default:
		return atRate
	}
}

func (r *pathRate) tag(limited, filler, frozen bool, now time.Time, size int, srtt time.Duration, idle bool) (byte, byte) {
	phase := r.phase(limited)
	var cycle byte
	if !filler {
		if r.mode == probeBandwidth {
			if limited {
				r.cycles[r.cycle%uint64(len(r.cycles))].full = false
			} else {
				cycle = byte(r.cycle%math.MaxUint8 + 1)
			}
		}
		if limited && !idle && phase == belowRate && now.Sub(r.lastNonFiller).Seconds()*r.pace(srtt) < float64(2*size) {
			phase = ignoreRate
		}
		r.lastNonFiller = now
	}
	if frozen {
		phase = ignoreRate
	} else if !filler && r.resume != nil && r.resume.stage == resumeSending {
		phase = resumeRate
		r.resume.sent += float64(size)
	}
	return phase, cycle
}

func (r *pathRate) count(phase, cycle byte, total, share float64) {
	got := total * share
	r.roundBytes.add(total, got, 1)
	if phase == resumeRate {
		r.resume.received += got
		r.resume.lost += total - got
		r.validateResume()
		return
	}
	if phase == ignoreRate {
		return
	}
	if phase == atRate {
		r.recent.add(total, got, 1)
	}
	if phase <= atRate {
		r.history[phase].add(total, got, 1)
		if !r.lossKnown && r.history[0].sent >= float64(32*r.mss) {
			below := r.history[0]
			r.weighLoss()
			if r.compareStart {
				r.compareStart = false
				r.checkDrain(below)
			}
		}
	}
	if cycle != 0 {
		for i := range r.cycles {
			c := &r.cycles[i]
			if c.id > 0 && byte(c.id%math.MaxUint8+1) == cycle {
				c.phases[phase].add(total, got, 1)
				break
			}
		}
	}
}

func (r *pathRate) weighLoss() {
	below, normal := r.history[0], r.history[1]
	if !r.lossKnown && below.sent < float64(32*r.mss) {
		return
	}
	r.lowLoss, r.lossKnown = below.loss(), true
	r.congested = normal.sent > 0 && normal.loss() > r.lowLoss+max(.02, r.lowLoss/2)
	decay := 1 - 1./cycleRounds
	if below.sent*decay >= float64(64*r.mss) {
		for i := range r.history {
			r.history[i].add(0, 0, decay)
		}
	}
}

func (r *pathRate) compensation() float64 {
	if !r.lossKnown || r.congested || r.lowLoss >= 1 {
		return 1
	}
	return 1 / (1 - r.lowLoss)
}

func (r *pathRate) finishLossRound(previous float64) {
	current := r.roundBytes
	if r.mode == startup {
		r.startBytes = r.priorBytes
		r.startBytes.add(current.sent, current.received, 1)
		r.priorBytes = current
	}
	if current.sent >= float64(32*r.mss) && r.excessLoss(current) {
		r.excessive++
	} else {
		r.excessive = 0
	}
	if r.recent.sent >= float64(30*r.mss) {
		r.periods = min(32, r.periods+1)
		delta := r.recent.loss() - r.mean
		weight := 1 / float64(r.periods)
		r.mean += weight * delta
		r.variance = (1 - weight) * (r.variance + weight*delta*delta)
		r.recent = delivery{}
	}
	r.weighLoss()
	r.roundBytes = delivery{}
	if r.mode == startup && !r.resuming() && r.excessive >= 2 {
		higher, lower := max(previous, r.lastSpeed), min(previous, r.lastSpeed)
		if lower > 0 && lower >= .6*higher {
			if higher < r.bandwidth {
				r.reset(higher)
			}
			r.filled = true
		}
	}
}

func (d delivery) counts(mss int) (int, int) {
	return int(d.sent/float64(mss) + .5), int((d.sent-d.received)/float64(mss) + .5)
}

func logChoose(n, k int) float64 {
	a, _ := math.Lgamma(float64(n) + 1)
	b, _ := math.Lgamma(float64(k) + 1)
	c, _ := math.Lgamma(float64(n-k) + 1)
	return a - b - c
}

// One-sided binomial tail for a round compared with the measured loss.
func (r *pathRate) excessLoss(d delivery) bool {
	if !r.lossKnown || r.congested {
		return d.loss() > .5
	}
	n, k := d.counts(r.mss)
	edge := 1 / float64(n+2)
	p := min(1-edge, max(edge, r.lowLoss))
	return unlikely(n, k, p)
}

// Use a two-sigma screen before evaluating the exact tail. This is also
// called for the complementary event when a path's loss rate drops.
func unlikely(n, k int, p float64) bool {
	mean := float64(n) * p
	if float64(k) <= mean {
		return false
	}
	excess := float64(k) - mean
	variance := mean * (1 - p)
	if excess*excess <= 4*variance {
		return false
	}
	return binomialTail(n, k, p, lossAlarm) < lossAlarm
}

// Evaluate P(X >= k) on the decreasing side of the distribution.
// Each step trades a failure for a success using the ratio of adjacent
// binomial coefficients. Stop once the loss decision is known.
func binomialTail(n, k int, p, stop float64) float64 {
	const relativeTolerance = 1e-13
	hits, misses := k, n-k
	logMass := logChoose(n, k) + float64(hits)*math.Log(p) + float64(misses)*math.Log1p(-p)
	mass := math.Exp(logMass)
	var tail float64
	for {
		tail += mass
		if misses <= 0 || tail >= stop || mass <= tail*relativeTolerance {
			return tail
		}
		hits++
		mass *= float64(misses) / float64(hits) * p / (1 - p)
		misses--
	}
}

// With no earlier low-rate samples, compare startup with drain using
// Fisher's exact test. Similar loss at both speeds permits another start.
func (r *pathRate) checkDrain(below delivery) {
	if r.mode != drain {
		return
	}
	n, k := r.startBytes.counts(r.mss)
	m, lost := below.counts(r.mss)
	all := logChoose(n+m, n)
	probability := 0.
	for i := k; i <= min(n, k+lost); i++ {
		term := math.Exp(logChoose(k+lost, i) + logChoose(n+m-k-lost, n-i) - all)
		probability += term
		if term < probability*1e-12 || probability >= lossAlarm {
			break
		}
	}
	if probability < lossAlarm {
		if !r.queues && r.bandwidth > 0 && r.bdpAt(1-probeStep) >= 30*r.mss {
			r.limitRate(r.bandwidth)
		}
	} else if lost > 0 {
		r.lowLoss = float64(k+lost) / float64(n+m)
		r.history[0] = delivery{sent: float64((n + m) * r.mss), received: float64((n + m - k - lost) * r.mss)}
		r.filled, r.peak, r.flat, r.excessive, r.queued = false, 0, 0, 0, 0
		r.start()
	}
}

func (r *pathRate) beginCycle(probe bool) {
	r.cycle++
	r.beforeSpeed, r.beforeQueue, r.probeQueue = r.bandwidth, r.standing, 0
	r.skip = !probe || r.cycle%(1<<min(r.failed, 3)) != 0
	r.cycles[r.cycle%uint64(len(r.cycles))] = gainCycle{id: r.cycle, full: !r.skip}
}

func (r *pathRate) resetCycles() {
	r.totals = [3]delivery{}
	r.duration, r.weight, r.resetAt = 0, 0, r.cycle+1
}

func (r *pathRate) limitRate(rate float64) {
	r.ceiling, r.raise, r.clean, r.failed = rate, 1./32, 0, 0
	r.reset(rate)
	r.resetCycles()
}

func (r *pathRate) evaluateCycle(c gainCycle) {
	if !c.full || c.id < r.resetAt {
		return
	}
	r.duration = .75*r.duration + c.duration.Seconds()
	r.weight = .75*r.weight + 1
	var total delivery
	for i, v := range c.phases {
		d := &r.totals[i]
		d.add(v.sent, v.received, .75)
		total.add(d.sent, d.received, 1)
	}
	p := total.loss()
	var loss, sd [3]float64
	for i, d := range r.totals {
		n := d.sent / float64(r.mss)
		if n < 30 || r.duration <= 0 {
			return
		}
		samples := r.weight
		if i == atRate {
			samples = max(1., r.duration/r.minimum.Seconds())
		}
		loss[i] = d.loss()
		sd[i] = math.Sqrt(r.variance/samples + p*(1-p)/n)
	}
	overloaded := loss[1]-loss[0] > max(.02, 2*math.Hypot(sd[0], sd[1]))
	gain := 1. + probeStep
	increase := (gain*(1-loss[2]) - (1 - loss[1])) / probeStep
	margin := 2 * math.Hypot(gain*sd[2], sd[1]) / probeStep
	threshold := (1 - loss[0]) / 2
	room, full := increase-margin > threshold, increase+margin < threshold
	switch {
	case overloaded:
		if full || r.raised {
			if r.raised {
				r.wait = min(64, 2*max(r.wait, 1))
			}
			r.raised = false
			r.limitRate(r.totals[1].received / r.duration)
		}
	case r.ceiling > 0 && (room || r.raised):
		r.failed = 0
		if r.raised {
			r.raised, r.wait = false, 1
			if r.raise >= probeStep {
				r.ceiling = 0
				return
			}
		}
		if room {
			r.clean++
			if r.clean >= r.wait {
				r.ceiling *= 1 + r.raise
				r.raise = min(probeStep, 2*r.raise)
				r.raised, r.clean = true, 0
				r.reset(r.ceiling)
				r.resetCycles()
			}
		}
	case full:
		r.failed++
		r.clean = 0
	case room:
		r.failed = 0
	}
}
