package tsubasa

import (
	"math"
	"math/bits"
)

// A report counts packets and bytes, without naming every lost packet.
// Group the packets into 32-byte ranges. Packets that could have been in
// the previous report constrain the totals but do not establish a loss.
const (
	sizeStep       = 32
	sizeBuckets    = 64
	sizeConfidence = 1e-9
)

type sizeGroup struct {
	count, low, high, bytes int
}

func (g *sizeGroup) merge(other sizeGroup) {
	if other.count == 0 {
		return
	}
	if g.count == 0 || other.low < g.low {
		g.low = other.low
	}
	g.high = max(g.high, other.high)
	g.count += other.count
	g.bytes += other.bytes
}

// Bound how many of this group could be lost, allowing for the range of
// lengths in both groups. No feasible count means incomplete feedback.
func (g sizeGroup) missing(rest sizeGroup, lost, bytes int) (low, high int) {
	low, high = -1, -1
	for n := max(lost-rest.count, 0); n <= min(g.count, lost); n++ {
		if n*g.low+(lost-n)*rest.low <= bytes && bytes <= n*g.high+(lost-n)*rest.high {
			if low < 0 {
				low = n
			}
			high = n
		}
	}
	return
}

type sizeBatch struct {
	groups        [sizeBuckets]struct{ regular, early sizeGroup }
	used, regular uint64
	all           sizeGroup
}

func sizeIndex(n int) int { return min(n/sizeStep, sizeBuckets-1) }

func (b *sizeBatch) add(n int, early bool) {
	k := sizeIndex(n)
	b.used |= 1 << k
	sample := sizeGroup{1, n, n, n}
	b.all.merge(sample)
	if early {
		b.groups[k].early.merge(sample)
	} else {
		b.regular |= 1 << k
		b.groups[k].regular.merge(sample)
	}
}

func (b *sizeBatch) other(k int, includeEarly bool) (g sizeGroup) {
	for mask := b.used; mask != 0; mask &= mask - 1 {
		i := bits.TrailingZeros64(mask)
		if i != k {
			g.merge(b.groups[i].regular)
		}
		if i != k || includeEarly {
			g.merge(b.groups[i].early)
		}
	}
	return
}

type sizeHistory struct {
	total, received, reports int
	other, lost              int
}

type sizeEvidence struct {
	band, threshold sizeHistory
}

func (h *sizeHistory) observe(n, received, others, losses int) {
	h.total += n
	h.received += received
	h.reports++
	h.other += others
	h.lost += losses
}

type packetSizes struct {
	passed, drops, suspect, vanished int
	limit                            int
	evidence                         *[sizeBuckets]sizeEvidence
}

func (s *packetSizes) delivered(n int) {
	if n <= 0 {
		return
	}
	s.passed = max(s.passed, n)
	if n >= s.drops {
		s.drops = 0
	}
	if s.evidence == nil {
		return
	}
	k := sizeIndex(n)
	s.evidence[k].band = sizeHistory{}
	for i := 0; i <= k; i++ {
		s.evidence[i].threshold = sizeHistory{}
	}
}

// Four or more losses confined to the longest range warrant a probe even
// before there are enough independent reports to lower the path MTU.
func (s *packetSizes) suspectSize(b *sizeBatch, lost, bytes int) int {
	if b.used == 0 || lost < 4 || lost >= b.all.count {
		return 0
	}
	k := bits.Len64(b.used) - 1
	group := b.groups[k].regular
	group.merge(b.groups[k].early)
	if group.count < 4 || group.count > lost || group.low <= s.passed {
		return 0
	}
	rest := b.other(k, false)
	for n := group.count - 1; n >= 0 && lost-n <= rest.count; n-- {
		if n*group.low+(lost-n)*rest.low <= bytes && bytes <= n*group.high+(lost-n)*rest.high {
			return 0
		}
	}
	return max(k*sizeStep, 1)
}

func relativeEntropy(x, y float64) float64 {
	if x <= 0 {
		return 0
	}
	return x * math.Log(x/y)
}

// Compare delivery above each possible cutoff with delivery below it.
// Use the most optimistic count for the long packets, so ordinary loss
// or an ambiguous report will not lower the size limit.
func (s *packetSizes) cutoff(b *sizeBatch, lost, bytes int) int {
	var long sizeGroup
	regular, earlyShort := 0, 0
	for mask := b.used; mask != 0; mask &= mask - 1 {
		earlyShort += b.groups[bits.TrailingZeros64(mask)].early.count
	}
	got, delivered := b.all.count-lost, b.all.bytes-bytes
	best, threshold := -math.Log(sizeConfidence), 0
	for k := bits.Len64(b.used) - 1; k > 0; k-- {
		g := b.groups[k]
		long.merge(g.regular)
		long.merge(g.early)
		regular += g.regular.count
		earlyShort -= g.early.count
		if got > b.all.count-long.count || delivered > b.all.bytes-long.bytes {
			s.delivered(long.low)
			break
		}
		if regular == 0 {
			continue
		}
		arrived := min(regular, delivered/long.low)
		short := b.all.count - long.count - earlyShort
		shortIn := got - arrived - earlyShort
		if shortIn <= 0 {
			continue
		}
		h := &s.evidence[k].threshold
		h.observe(regular, arrived, short, short-shortIn)
		if h.reports < 3 {
			continue
		}
		p := 1 - float64(h.lost+1)/float64(h.other+2)
		q := float64(h.received) / float64(h.total)
		if q < p {
			score := float64(h.total) * (relativeEntropy(q, p) + relativeEntropy(1-q, 1-p))
			if score > best {
				best, threshold = score, k*sizeStep
			}
		}
	}
	if threshold > 0 {
		s.passed, s.drops = 0, threshold
		for i := range s.evidence {
			s.evidence[i].threshold = sizeHistory{}
		}
	}
	return threshold
}

func (s *packetSizes) assess(b *sizeBatch, lost, bytes int) {
	if lost < 0 || b.regular == 0 {
		return
	}
	if s.evidence == nil && lost == 0 {
		// Only regular packets identify an exact length. A bucket made
		// up of late arrivals alone only proves its shortest length.
		k := bits.Len64(b.used) - 1
		g := b.groups[k].regular
		g.merge(b.groups[k].early)
		if k > 0 {
			s.delivered(g.low)
		}
		if bytes == 0 {
			s.delivered(b.groups[bits.Len64(b.regular)-1].regular.high)
		}
		return
	}
	if s.evidence == nil {
		s.evidence = new([sizeBuckets]sizeEvidence)
	}
	found := s.cutoff(b, lost, bytes) > 0
	for mask := b.regular; mask != 0; mask &= mask - 1 {
		k := bits.TrailingZeros64(mask)
		g := b.groups[k].regular
		least, most := g.missing(b.other(k, true), lost, bytes)
		switch {
		case most < 0:
			continue
		case most < g.count:
			if lost == 0 {
				s.delivered(g.high)
			} else {
				s.delivered(g.low)
			}
		case least == g.count && lost < b.all.count:
			h := &s.evidence[k].band
			h.observe(g.count, 0, b.all.count-g.count, lost-g.count)
			p := float64(h.lost+1) / float64(h.other+2)
			if !found && h.reports >= 3 && float64(h.total) >= math.Log(sizeConfidence)/math.Log(p) {
				found = true
				*h = sizeHistory{}
				cutoff := max(k*sizeStep, 1)
				s.vanished = cutoff
				if s.passed <= cutoff+sizeStep {
					s.passed, s.drops = 0, cutoff
				}
			}
		}
	}
}

func (s *packetSizes) checkSizes(b *sizeBatch, sent, got, owed uint64, receivedBytes int) {
	lostBytes := b.all.bytes - receivedBytes
	if uint64(b.all.count) != sent {
		return
	}
	if owed == 0 && got == sent+1 && lostBytes < 0 {
		s.delivered(-lostBytes)
	}
	s.suspect = s.suspectSize(b, int(sent)-int(got), lostBytes)
	if owed == 0 && got <= sent {
		s.assess(b, int(sent-got), lostBytes)
	}
}
