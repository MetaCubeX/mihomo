package tsubasa

import (
	"math"
	"math/bits"
	"time"
)

const (
	lossHint      = 64 // one bit per outcome in the short history
	lossWindow    = 512
	repairLossCap = .8
	bulkChance    = .5
	repairChance  = .97
	tailChance    = .999
)

// Use the full traffic history for the base rate. Only regular data can
// tell us how much losses fluctuate without the effect of rate probes.
type stripeLoss struct {
	history   delivery
	at        time.Time
	variation lossVariation

	recent        uint64
	filled, reset int
	rate          float64
	samples       int
}

type lossVariation struct {
	packets, lost, batches float64
	mean, variance         float64
}

// A report can straddle more than one block. Split its loss count in
// proportion to the number of packets contributed to each block.
func (v *lossVariation) add(n, lost float64) {
	for n > 0 {
		if v.packets+n < lossHint {
			v.packets += n
			v.lost += lost
			return
		}
		part := min(1., (lossHint-v.packets)/n)
		v.sample((v.lost + lost*part) / lossHint)
		v.packets, v.lost = 0, 0
		n *= 1 - part
		lost *= 1 - part
	}
}

// Use the population variance of block rates, limiting the weight of
// old observations once the running average spans 64 blocks.
func (v *lossVariation) sample(rate float64) {
	const blocks = 64
	v.batches = min(v.batches+1, blocks)
	delta := rate - v.mean
	v.mean += delta / v.batches
	v.variance = (v.variance + delta*delta/v.batches) * (1 - 1/v.batches)
}

func (s *stripeLoss) add(n, lost uint64, now time.Time) {
	const lifetime = 10 * time.Second
	weight := math.Exp(-now.Sub(s.at).Seconds() / lifetime.Seconds())
	s.history.add(float64(n), float64(n-lost), weight)
	s.at = now

	// A clean report on a clean path cannot trigger a change of rate.
	// Advance the two sample counts without replaying identical outcomes.
	if lost == 0 && s.rate == 0 && s.recent == 0 && s.reset == 0 {
		count := int(min(n, lossWindow))
		s.filled = min(lossHint, s.filled+count)
		s.samples = min(lossWindow, s.samples+count)
		return
	}

	// Loss j belongs to packet ceil(j*n/lost). Distribute the gaps
	// between losses without multiplying packet counts.
	var progress uint64
	for left := n; left != 0; left-- {
		progress += lost
		if progress < n {
			s.observe(0)
		} else {
			progress -= n
			s.observe(1)
		}
	}
}

func (s *stripeLoss) observe(missed uint64) {
	s.recent = s.recent<<1 | missed
	s.samples = min(lossWindow, s.samples+1)
	s.rate += (float64(missed) - s.rate) / float64(s.samples)
	s.filled = min(lossHint, s.filled+1)
	if s.filled < lossHint || s.samples <= lossHint {
		return
	}

	// A significant change discards older history. Rebase once more
	// after the first completely independent block on the new path.
	losses := bits.OnesCount64(s.recent)
	if s.reset == 0 {
		const edge = 1. / lossWindow
		p := min(1-edge, max(edge, s.rate))
		if !unlikely(lossHint, losses, p) && !unlikely(lossHint, lossHint-losses, 1-p) {
			return
		}
		s.reset = lossHint
	} else {
		s.reset--
		if s.reset != 0 {
			return
		}
	}
	s.samples = lossHint
	s.rate = float64(losses) / lossHint
}

func (s *stripeLoss) estimate(margin, variable bool) float64 {
	p := s.rate
	if margin && s.samples > 0 && p > 0 && p < 1 {
		p += math.Sqrt(p * (1 - p) / float64(s.samples))
	}
	// Independent packet losses already explain part of the variance.
	// Only budget for the excess when protecting a tail.
	v := &s.variation
	if variable && v.batches >= 4 {
		random := v.mean * (1 - v.mean) / lossHint
		if v.variance > random {
			p += 2 * math.Sqrt(v.variance-random)
		}
	}
	return min(repairLossCap, p)
}

func (m *mux) lossFor(l *lane, margin, variable bool) float64 {
	switch {
	case l != nil && l.losses.samples > 0:
		return l.losses.estimate(margin, variable)
	case m.rx.total == 0:
		return 0
	default:
		// Before the first report, estimate from the reverse direction.
		var back stripeLoss
		back.samples = int(min(lossWindow, m.rx.total))
		back.rate = float64(m.rx.lost) / float64(m.rx.total)
		return back.estimate(margin, false)
	}
}

func atLeast(n, need int, p float64) float64 {
	if need <= 0 {
		return 1
	}
	if p <= 0 || n < need {
		return 0
	}
	if p >= 1 {
		return 1
	}
	// Sum away from the mode. Below it, count failures instead.
	if float64(need) > float64(n+1)*p {
		return binomialTail(n, need, p, 1)
	}
	return 1 - binomialTail(n, n+1-need, 1-p, 1)
}

// The sender reuses both probability tables across stripes.
type repairOdds struct {
	loss, delivered []float64
}

// Generate relative binomial weights from the mode, where the largest
// weight is one. The normalizer includes even the outcomes we won't use.
func binomialWeights(dst *[]float64, n int, p float64) float64 {
	if cap(*dst) < n+1 {
		*dst = make([]float64, n+1)
	}
	row := (*dst)[:n+1]
	*dst = row
	mode := min(int(p*float64(n+1)), n)
	odds := p / (1 - p)
	row[mode] = 1
	total := 1.
	for j := mode + 1; j <= n; j++ {
		row[j] = row[j-1] * float64(n+1-j) / float64(j) * odds
		total += row[j]
	}
	for j := mode - 1; j >= 0; j-- {
		row[j] = row[j+1] * float64(j+1) / float64(n-j) / odds
		total += row[j]
	}
	return total
}

func (o *repairOdds) covered(p float64, cost, need, sources, repairs int) float64 {
	if cost == 1 {
		// Originals and repairs are interchangeable.
		return atLeast(sources+repairs, sources+need, 1-p)
	}
	if need > repairs {
		return 0
	}
	if sources == 0 || 1-p >= 1 {
		return atLeast(repairs, need, 1-p)
	}

	// For half-size symbols, condition on the number of lost originals.
	// Compute only the delivery tails that can enter that sum.
	limit := min(sources, (repairs-need)/cost)
	lossTotal := binomialWeights(&o.loss, sources, p)
	deliveryTotal := binomialWeights(&o.delivered, repairs, 1-p)
	tail := 0.
	for j := repairs; j >= max(need, 1); j-- {
		tail += o.delivered[j] / deliveryTotal
		o.delivered[j] = tail
	}
	chance := 0.
	for _, weight := range o.loss[:limit+1] {
		mass := weight / lossTotal
		if need > 0 {
			mass *= o.delivered[need]
		}
		chance += mass
		need += cost
	}
	return chance
}
