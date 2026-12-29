package tsubasa

import (
	"math"
	"math/bits"
	"time"
)

const (
	lossHint      = 64
	lossWindow    = 512
	repairLossCap = .8
	bulkChance    = .5
	repairChance  = .97
	tailChance    = .999
)

// The repair budget follows all losses, including those caused by probes.
// Estimate variation separately from just the packets sent without probing.
type stripeLoss struct {
	rate                   float64
	samples, filled, reset int
	recent                 uint64
	variation              lossVariation
	history                delivery
	at                     time.Time
}

type lossVariation struct {
	packets, lost, batches float64
	mean, variance         float64
}

func (v *lossVariation) add(n, lost float64) {
	for n > 0 {
		share := min(1., (lossHint-v.packets)/n)
		v.packets += share * n
		v.lost += share * lost
		if share == 1 && v.packets < lossHint {
			return
		}
		n, lost = n*(1-share), lost*(1-share)
		v.batches = min(64., v.batches+1)
		d := v.lost/lossHint - v.mean
		v.mean += d / v.batches
		v.variance = (1 - 1/v.batches) * (v.variance + d*d/v.batches)
		v.packets, v.lost = 0, 0
	}
}

func (s *stripeLoss) add(n, lost uint64, now time.Time) {
	s.history.add(float64(n), float64(n-lost), math.Exp(-now.Sub(s.at).Seconds()/10))
	s.at = now
	// Feedback is cumulative. Distribute the losses uniformly inside its
	// interval instead of inventing a run of losses at either end.
	var remainder uint64
	for i := uint64(0); i < n; i++ {
		s.recent <<= 1
		remainder += lost
		if remainder >= n {
			s.recent |= 1
			remainder -= n
		}
		s.samples = min(s.samples+1, lossWindow)
		s.rate += (float64(s.recent&1) - s.rate) / float64(s.samples)
		if s.filled < lossHint {
			s.filled++
			if s.filled < lossHint {
				continue
			}
		}
		k := bits.OnesCount64(s.recent)
		if s.reset > 0 {
			s.reset--
			if s.reset != 0 {
				continue
			}
		} else {
			p := min(1-1./lossWindow, max(1./lossWindow, s.rate))
			if s.samples <= lossHint || !unlikely(lossHint, k, p) && !unlikely(lossHint, lossHint-k, 1-p) {
				continue
			}
			s.reset = lossHint
		}
		s.samples, s.rate = lossHint, float64(k)/lossHint
	}
}

func (s *stripeLoss) estimate(margin, variable bool) float64 {
	p := s.rate
	if margin && s.samples > 0 && p > 0 && p < 1 {
		p += math.Sqrt(p * (1 - p) / float64(s.samples))
	}
	if v := &s.variation; variable && v.batches >= 4 {
		p += 2 * math.Sqrt(max(0., v.variance-v.mean*(1-v.mean)/lossHint))
	}
	return min(repairLossCap, p)
}

func (m *mux) lossFor(l *lane, margin, variable bool) float64 {
	if l != nil && l.losses.samples != 0 {
		return l.losses.estimate(margin, variable)
	}
	if m.rx.total == 0 {
		return 0
	}
	// Until the sender gets feedback, the reverse direction is its only
	// indication of how much protection a first response may need.
	back := stripeLoss{rate: float64(m.rx.lost) / float64(m.rx.total), samples: int(min(m.rx.total, lossWindow))}
	return back.estimate(margin, variable)
}

func atLeast(n, need int, probability float64) float64 {
	switch {
	case need <= 0:
		return 1
	case need > n || probability <= 0:
		return 0
	case probability >= 1:
		return 1
	case float64(need) <= float64(n+1)*probability:
		return 1 - binomialTail(n, n-need+1, 1-probability, 1)
	default:
		return binomialTail(n, need, probability, 1)
	}
}

// With half-size symbols a lost source costs two successful repairs.
// The two independent binomial distributions are reused between packets.
type repairOdds struct {
	loss, delivered []float64
}

func probabilities(row []float64, n int, p float64) []float64 {
	if cap(row) <= n {
		row = make([]float64, n+1)
	}
	row = row[:n+1]
	center := min(n, int(float64(n+1)*p))
	// Start at the mode to avoid underflow, and normalize after expanding
	// in both directions.
	row[center] = 1
	sum := 1.
	ratio := p / (1 - p)
	for k := center; k < n; k++ {
		row[k+1] = row[k] * float64(n-k) / float64(k+1) * ratio
		sum += row[k+1]
	}
	for k := center; k > 0; k-- {
		row[k-1] = row[k] * float64(k) / float64(n-k+1) / ratio
		sum += row[k-1]
	}
	for k := range row {
		row[k] /= sum
	}
	return row
}

func (o *repairOdds) covered(p float64, cost, need, sources, repairs int) float64 {
	if cost == 1 {
		return atLeast(sources+repairs, sources+need, 1-p)
	}
	if repairs < need {
		return 0
	}
	if sources == 0 || p <= 0 || 1-p >= 1 {
		return atLeast(repairs, need, 1-p)
	}
	o.loss = probabilities(o.loss, sources, p)
	o.delivered = probabilities(o.delivered, repairs, 1-p)
	for k := repairs - 1; k >= 0; k-- {
		o.delivered[k] += o.delivered[k+1]
	}
	chance := 0.
	for k, mass := range o.loss {
		goal := need + cost*k
		if goal > repairs {
			break
		}
		if goal <= 0 {
			chance += mass
		} else {
			chance += mass * o.delivered[goal]
		}
	}
	return chance
}
