package tsubasa

import (
	"math"
	"time"
)

const pauseHistoryBits = 1 << 15

// SOURCE and REPAIR elicit a bitmap for the last 128 datagrams. Count
// losses after a short reordering allowance, separately for packets that
// followed a gap. An idle path can reveal the loss without our own queue.
type datagramLoss struct {
	lastSend, lastReport time.Time
	sent, through        uint64
	gap, clean           float64
	paused               *[pauseHistoryBits / 64]uint64
	all, rested          lossCounts
	queue                [4]time.Duration
}

type lossCounts struct {
	samples, losses, variance float64
}

type lossModel struct {
	rate, dispersion float64
	congested        bool
}

func (c *lossCounts) update(n, lost, weight float64) {
	c.samples = c.samples*weight + n
	c.losses = c.losses*weight + lost
	c.variance *= weight
	if n > 0 {
		d := lost - c.losses/c.samples*n
		c.variance += d * d
	}
}

func (c lossCounts) model() lossModel {
	if c.losses < .01 {
		return lossModel{dispersion: 1}
	}
	if c.losses >= c.samples {
		return lossModel{rate: 1, dispersion: 1}
	}
	p := c.losses / c.samples
	return lossModel{rate: p, dispersion: max(1., c.variance/(c.samples*p*(1-p)))}
}

func (d *datagramLoss) send(number uint64, now time.Time) {
	if d.paused == nil {
		d.paused = new([pauseHistoryBits / 64]uint64)
	}
	word, bit := &d.paused[number/64%uint64(len(d.paused))], uint64(1)<<(number%64)
	interval := now.Sub(d.lastSend).Seconds()
	if interval > d.gap {
		*word |= bit
	} else {
		*word &^= bit
	}
	d.gap += (min(interval, .02) - d.gap) / 32
	d.lastSend, d.sent = now, max(d.sent, number)
}

func (d *datagramLoss) report(number uint64, bitmap [2]uint64, queue time.Duration, now time.Time) {
	copy(d.queue[:], d.queue[1:])
	d.queue[len(d.queue)-1] = queue
	if bitmap == [2]uint64{} || number > d.sent || number <= d.through {
		return
	}
	hold := min(uint64(.003/max(d.gap, 1e-6)), min((number-d.through)/2, 64))
	first := max(d.through+1, number-min(number, reportBitmapBits-1))
	first = max(first, d.sent-min(d.sent, pauseHistoryBits-1))
	last := number - hold
	if first > last {
		return
	}
	var missing, runs, idle, idleLost float64
	previous := true
	for i := first; i <= last; i++ {
		back := number - i
		got := bitmap[back/64]&(1<<(back%64)) != 0
		if d.paused[i/64%uint64(len(d.paused))]&(1<<(i%64)) != 0 {
			idle++
			if !got {
				idleLost++
			}
		}
		if !got {
			missing++
			if previous {
				runs++
			}
		}
		previous = got
	}
	d.through = last
	weight := 1.
	if !d.lastReport.IsZero() {
		weight = math.Exp(-float64(now.Sub(d.lastReport)) / float64(2*time.Second))
	}
	d.lastReport = now
	n := float64(last - first + 1)
	expected := max(1., d.all.losses*weight) / max(1., d.all.samples*weight) * n
	if runs > expected+4*math.Sqrt(expected)+1 {
		weight = 0 // abrupt change, stop averaging with the old link
	}
	d.all.update(n, missing, weight)
	d.rested.update(idle, idleLost, weight)
	d.clean = min(1e5, d.clean+n)
	if missing > 0 {
		d.clean = 0
	}
}

func (d *datagramLoss) estimate() (lossModel, float64) {
	all, idle := d.all.model(), d.rested.model()
	all.congested = true
	for _, q := range d.queue {
		if q <= 3*time.Millisecond {
			all.congested = false
			break
		}
	}
	if all.rate == 0 {
		return all, max(d.clean, d.all.samples)
	}
	if d.rested.samples > 0 && idle.rate+2*math.Sqrt(all.rate*(1-all.rate)*idle.dispersion/d.rested.samples) < all.rate {
		idle.congested = true
		return idle, d.all.samples
	}
	return all, d.all.samples
}

func (s *session) datagramModel() lossModel {
	model := lossModel{dispersion: 1}
	var count float64
	for i, d := range s.along.paths {
		if d == nil || s.activePaths&(1<<i) == 0 {
			continue
		}
		path, n := d.estimate()
		if n == 0 {
			continue
		}
		count += n
		model.rate += (path.rate - model.rate) * n / count
		model.dispersion = max(model.dispersion, path.dispersion)
		model.congested = model.congested || path.congested
	}
	// One-sided 95% Wilson upper bound with a conservative startup cap.
	const z = 1.645
	n, p := max(.001, count), model.rate
	upper := (p + z*z/(2*n) + z*math.Sqrt(p*(1-p)/n+z*z/(4*n*n))) / (1 + z*z/n)
	model.rate = min(upper, min(.6, max(.1, 1.5*p)))
	return model
}

// Find the smallest repair budget whose negative binomial tail is at
// most miss. For bursts beyond the decoder window, scale its budget
// in proportion to the burst size.
func (m lossModel) repairs(k, miss float64) float64 {
	if m.rate <= 0 || k <= 0 {
		return 0
	}
	n := min(k, maxGaps)
	p := 1 - (1-m.rate)/m.dispersion
	r := n * m.rate / (m.dispersion - 1 + m.rate)
	mass := math.Pow(1-p, r)
	uncovered := 1.
	var count float64
	for count < maxSources {
		uncovered -= mass
		if uncovered <= miss {
			break
		}
		// P(j+1) / P(j) = p * (r+j) / (j+1).
		numerator := p * (r + count)
		count++
		mass *= numerator / count
	}
	if k > maxGaps {
		return k * (count / maxGaps)
	}
	return count
}

func (m lossModel) isolated() lossModel {
	return lossModel{rate: m.rate / m.dispersion, dispersion: 1}
}
