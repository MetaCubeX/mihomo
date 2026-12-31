package tsubasa

import (
	"math"
	"math/bits"
	"time"
)

const (
	pauseHistoryBits = 1 << 15
	datagramSlack    = 3 * time.Millisecond
	queueReports     = 4
)

// The peer counts backwards from the packet named in its report. Store
// idle starts in the same bit order so both bitmaps can be compared directly.
type pauseHistory [pauseHistoryBits / 64]uint64

func (h *pauseHistory) endingAt(number uint64) uint64 {
	index := number / 64 % uint64(len(h))
	shift := 63 - number%64
	previous := (index + uint64(len(h)) - 1) % uint64(len(h))
	return h[index]>>shift | h[previous]<<(64-shift)
}

// Count the bits in [skip, end) of the report. A run starts at a missing
// bit whose neighbour toward the newest packet was present. Carry that
// bit across the word boundary, including when the first word was skipped.
func (h *pauseHistory) count(number uint64, bitmap [2]uint64, skip, end uint64) (lost, runs, idle, idleLost int) {
	var carry uint64
	for _, received := range bitmap {
		mask := (^uint64(0) << skip) & (^uint64(0) >> (64 - min(end, 64)))
		paused := h.endingAt(number) & mask
		missing := mask &^ received
		idle += bits.OnesCount64(paused)
		idleLost += bits.OnesCount64(paused & missing)
		lost += bits.OnesCount64(missing)
		runs += bits.OnesCount64(missing &^ (missing<<1 | carry))
		if end <= 64 {
			break
		}
		carry = missing >> 63
		number, skip, end = number-64, 0, end-64
	}
	return
}

type datagramLoss struct {
	paused               *pauseHistory
	sent, through        uint64
	lastSend, lastReport time.Time
	gap, clean           float64
	queued               int
	all, rested          lossCounts
}

func (d *datagramLoss) send(number uint64, now time.Time) {
	const maxGap = 20 * time.Millisecond
	if d.paused == nil {
		d.paused = new(pauseHistory)
	}
	elapsed := now.Sub(d.lastSend).Seconds()
	d.lastSend = now
	d.sent = max(number, d.sent)
	word := &d.paused[number/64%uint64(len(d.paused))]
	mask := uint64(1) << (63 - number%64)
	*word &^= mask
	if elapsed > d.gap {
		*word |= mask
	}
	d.gap += (min(elapsed, maxGap.Seconds()) - d.gap) / 32
}

func (d *datagramLoss) report(number uint64, bitmap [2]uint64, queue time.Duration, now time.Time) {
	d.queued = min(queueReports, d.queued+1)
	if queue <= datagramSlack {
		d.queued = 0
	}
	// Intersect the report with the uncounted packets still in the send
	// history. Leave the newest half (at most one reorder interval) open.
	if bitmap == [2]uint64{} || number <= d.through || number > d.sent || d.sent-number >= pauseHistoryBits {
		return
	}
	span := number - d.through
	end := min(span, min(reportBitmapBits, pauseHistoryBits-(d.sent-number)))
	skip := min(span/2, min(reportBitmapBits/2, uint64(datagramSlack.Seconds()/max(d.gap, 1e-6))))
	if end <= skip {
		return
	}
	missed, runs, idle, idleLost := d.paused.count(number, bitmap, skip, end)
	d.through = number - skip
	n := float64(end - skip)
	weight := d.retention(now, n, runs)
	d.lastReport = now
	d.all.update(n, float64(missed), weight)
	d.rested.update(float64(idle), float64(idleLost), weight)
	if missed == 0 {
		d.clean = min(1e5, d.clean+n)
	} else {
		d.clean = 0
	}
}

// Decay observations over two seconds. Several independent gaps can
// signal a change of path. A single long gap preserves the history.
func (d *datagramLoss) retention(now time.Time, n float64, runs int) float64 {
	weight := 1.
	if !d.lastReport.IsZero() {
		weight = math.Exp(-float64(now.Sub(d.lastReport)) / float64(2*time.Second))
	}
	if runs > 1 {
		expected := max(1., d.all.losses*weight) / max(1., d.all.samples*weight) * n
		if float64(runs) > expected+4*math.Sqrt(expected)+1 {
			return 0
		}
	}
	return weight
}

type lossCounts struct {
	samples, losses, variance float64
}

type lossModel struct {
	rate, dispersion float64
	congested        bool
}

func (c *lossCounts) update(n, lost, weight float64) {
	samples := c.samples*weight + n
	failures := c.losses*weight + lost
	residual := 0.
	if n != 0 {
		residual = lost - failures/samples*n
	}
	c.samples, c.losses = samples, failures
	c.variance = c.variance*weight + residual*residual
}

func (c lossCounts) model() lossModel {
	m := lossModel{dispersion: 1}
	if c.losses >= .01 {
		m.rate = min(1., c.losses/c.samples)
		// Compare observed variance with independent packet loss.
		expected := c.samples * m.rate * (1 - m.rate)
		if expected > 0 {
			m.dispersion = max(1., c.variance/expected)
		}
	}
	return m
}

// A materially better result after an idle interval isolates background
// loss from queue pressure. Keep the full sample weight for path mixing.
func (d *datagramLoss) estimate() (lossModel, float64) {
	m := d.all.model()
	m.congested = d.queued == queueReports
	weight := d.all.samples
	switch {
	case m.rate == 0:
		weight = max(weight, d.clean)
	case d.rested.samples > 0:
		rested := d.rested.model()
		variance := m.rate * (1 - m.rate) * rested.dispersion / d.rested.samples
		if rested.rate+2*math.Sqrt(variance) < m.rate {
			rested.congested = true
			return rested, weight
		}
	}
	return m, weight
}

func (s *session) datagramModel() lossModel {
	m := lossModel{dispersion: 1}
	var samples float64
	for paths := s.activePaths; paths != 0; paths &= paths - 1 {
		d := s.along.paths[bits.TrailingZeros16(paths)]
		if d == nil {
			continue
		}
		path, n := d.estimate()
		if n > 0 {
			samples += n
			m.rate += (path.rate - m.rate) * n / samples
			m.dispersion = max(m.dispersion, path.dispersion)
			m.congested = m.congested || path.congested
		}
	}
	// Limit the one-sided 95% estimate on lightly sampled paths.
	const z = 1.645
	n, p := max(.001, samples), m.rate
	limit := min(.6, max(.1, 1.5*p))
	upper := (p + z*z/(2*n) + z*math.Sqrt(p*(1-p)/n+z*z/(4*n*n))) / (1 + z*z/n)
	m.rate = min(upper, limit)
	return m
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
