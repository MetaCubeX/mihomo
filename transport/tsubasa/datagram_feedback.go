package tsubasa

import (
	"math"
	"time"

	"github.com/metacubex/randv2"
)

// Legacy FEC is receiver-driven. Measure missing original symbols even
// when a repair delivered their data. A late original is not a loss.
type groupFeedback struct {
	watched                        bool
	symbols, counted, rebuilt      uint64
	expected, arrived              int
	mean, square                   float64
	at, due, since, watch          time.Time
	got, total, lastGot, lastTotal uint64
	asked                          int
	loss                           float64
	calm                           groupCalm
}

type groupCalm struct {
	threshold           uint64
	got, total, rebuilt uint64
	clean, wide, rest   uint64
	level               byte
	owed                int64
	until               time.Time
}

func (c *groupCalm) update(got, total, rebuilt uint64, now time.Time, flush time.Duration) {
	threshold := c.threshold
	if threshold == 0 {
		threshold = 3001
	}
	c.wide, c.rest = max(c.wide, threshold), max(c.rest, threshold)
	if got < c.got || total < c.total || rebuilt < c.rebuilt {
		c.got, c.total, c.rebuilt, c.until = 0, 0, 0, time.Time{}
	}
	sent, received, recovered := total-c.total, got-c.got, rebuilt-c.rebuilt
	c.got, c.total, c.rebuilt = got, total, rebuilt
	missed := int64(sent) - int64(received)
	if missed > 0 && c.level != 0 && c.until.IsZero() {
		c.rest = min(c.rest*2, 64*threshold)
		c.owed, c.until = 0, now.Add(2*flush+10*time.Millisecond)
	}
	if !c.until.IsZero() {
		c.owed += missed - int64(recovered)
		if c.owed <= 0 {
			c.until = time.Time{}
		} else if !now.Before(c.until) {
			c.wide = min(c.wide*2, 64*threshold)
			c.rest, c.until = max(c.rest, c.wide), time.Time{}
		}
	}
	if missed > 0 {
		c.level, c.clean = 0, 0
		return
	}
	c.clean += sent
	if c.clean >= c.rest {
		c.level = fecRest
		if c.rest > threshold && c.clean >= 8*c.rest {
			c.rest = max(c.wide, c.rest/2)
		}
	} else if c.clean >= c.wide {
		c.level = fecWide
	}
	if c.level != 0 && c.wide > threshold && c.clean >= 8*c.wide {
		c.wide /= 2
	}
}

func (f *groupFeedback) observe(k int) {
	n := float64(k)
	if f.mean == 0 {
		f.mean, f.square = n, n*n
	} else {
		f.mean += (n - f.mean) / 64
		f.square += (n*n - f.square) / 64
	}
}

func (f *groupFeedback) finish(g *generation) {
	if g.counted {
		return
	}
	g.counted = true
	k := g.count
	if k == 0 {
		if f.mean < .5 {
			return
		}
		k = max(g.arrived, int(f.mean+.5))
	}
	f.expected += k
	f.arrived += min(k, g.arrived)
	if f.expected > 4096 {
		f.expected /= 2
		f.arrived /= 2
	}
}

func wilsonBound(p float64, n int, z float64) float64 {
	if n <= 0 {
		return p
	}
	p = max(0., min(1., p))
	samples := float64(n)
	return min(1., (p*samples+z*z/2+z*math.Sqrt(samples*p*(1-p)+z*z/4))/(samples+z*z))
}

// For a lost source, recovery fails if at least r of the remaining
// k+r-1 packets were lost too. Sum that tail in log space.
func groupResidual(p float64, k, r int) float64 {
	if p <= 0 || k <= 0 {
		return 0
	}
	if p >= 1 {
		return 1
	}
	n := k + r - 1
	sum := 0.
	base, _ := math.Lgamma(float64(n + 1))
	failed, passed := math.Log(p), math.Log1p(-p)
	for i := r; i <= n; i++ {
		a, _ := math.Lgamma(float64(i + 1))
		b, _ := math.Lgamma(float64(n - i + 1))
		sum += math.Exp(base - a - b + float64(i+1)*failed + float64(n-i)*passed)
	}
	return sum
}

func (s *session) groupRepairs(p float64, k int) int {
	left, right := max(1, s.config.FECMin), s.config.FECMax
	for left < right {
		r := (left + right) / 2
		if groupResidual(p, k, r) <= s.config.FECTarget {
			right = r
		} else {
			left = r + 1
		}
	}
	return left
}

func (s *session) askRepairs(n int, loss float64, flags byte) {
	n = max(n, s.config.FECMin)
	if s.group.history != nil {
		flags |= fecHARQ
	}
	ppm := int64(max(0., min(1., loss)) * fecLossScale)
	q := uint16((ppm*math.MaxUint16 + fecLossScale/2) / fecLossScale)
	b := be.AppendUint16(nil, uint16(n))
	b = be.AppendUint16(b, q)
	s.declare(fieldFEC, append(b, flags))
}

func (f *groupFeedback) begin(s *session, now time.Time) {
	f.at, f.since, f.watch = now, now, now
	switch {
	case f.calm.level == fecRest:
		s.askRepairs(1, 0, fecRest)
	case f.asked == 0:
		s.askRepairs(1, 0, fecKeep)
	default:
		s.askRepairs(f.asked, f.loss, f.calm.level)
	}
}

func (f *groupFeedback) missing() (uint64, uint64) {
	if f.total < f.lastTotal || f.got < f.lastGot {
		f.lastTotal, f.lastGot = 0, 0
	}
	sent, got := f.total-f.lastTotal, f.got-f.lastGot
	return sent - min(sent, got), sent
}

func (f *groupFeedback) adjust(s *session, k int, now time.Time) {
	missing, sent := f.missing()
	f.lastGot, f.lastTotal, f.since, f.watch = f.got, f.total, now, now
	if s.config.FECMin == 0 {
		f.calm.update(f.got, f.total, f.rebuilt, now, s.config.FECFlush)
	}
	if f.calm.level == fecRest {
		f.asked, f.loss = 0, 0
		s.askRepairs(1, 0, fecRest)
		return
	}
	if f.expected == 0 {
		s.askRepairs(1, 0, fecKeep|f.calm.level)
		return
	}
	f.loss = 1 - float64(f.arrived)/float64(f.expected)
	p := wilsonBound(f.loss, f.expected, 1.645)
	if k <= 4 {
		p = float64(missing+1) / float64(sent+2)
	}
	f.asked = s.groupRepairs(p, k)
	s.askRepairs(f.asked, f.loss, f.calm.level)
}

func (f *groupFeedback) sooner(s *session, k int, now time.Time) {
	f.watch = now.Add(now.Sub(f.since))
	missing, n := f.missing()
	if n == 0 {
		return
	}
	loss := float64(missing) / float64(n)
	if f.asked > 0 && (missing < 3 || 1-wilsonBound(1-loss, int(n), 2.6) <= f.loss) {
		return
	}
	r := s.groupRepairs(float64(missing+1)/float64(n+2), k)
	if r > f.asked {
		f.asked, f.loss = r, loss
		s.askRepairs(r, loss, 0)
	}
}

type gapWatch struct {
	late       delayWindow
	gap, since time.Time
	missing    uint64
}

func (f *groupFeedback) packet(p *udpPath, ahead uint64, used bool, now time.Time) {
	if used {
		f.got++
		f.total += ahead
	}
	w := &p.gaps
	w.late.advance()
	if ahead > 1 {
		w.gap = now
		if f.calm.level != 0 || f.mean > 0 && f.square <= 4*f.mean && !now.Before(f.watch) {
			if w.missing == 0 {
				w.since = now
			}
			w.missing += ahead - 1
		}
	} else if ahead == 0 && !w.gap.IsZero() {
		w.late.recent = max(w.late.recent, now.Sub(w.gap))
		if w.missing != 0 {
			w.missing--
		}
	}
}

func (f *groupFeedback) round(s *session, now, next time.Time) time.Time {
	k, sparse := s.config.FECGen, false
	if f.mean > 0 {
		k = int(f.square/f.mean + .5)
		sparse = f.square <= 4*f.mean
	}
	missing := false
	for _, p := range s.paths {
		if p == nil || p.gaps.missing == 0 {
			continue
		}
		due := p.gaps.since.Add(p.gaps.late.wait())
		if now.Before(due) {
			next = earlier(next, due)
		} else {
			p.gaps.missing, missing = 0, true
		}
	}
	if !f.calm.until.IsZero() || missing && f.calm.level != 0 {
		previous := f.calm.level
		if s.config.FECMin == 0 {
			f.calm.update(f.got, f.total, f.rebuilt, now, s.config.FECFlush)
		}
		if previous != 0 && f.calm.level == 0 {
			f.adjust(s, k, now)
		}
	} else if missing && sparse {
		f.sooner(s, k, now)
	}
	if f.due.IsZero() {
		if f.symbols != f.counted {
			d := time.Duration((.7 + .6*randv2.Float64()) * float64(s.config.FECAdapt))
			f.due = f.at.Add(d)
			if f.due.Before(now.Add(d / 2)) {
				f.due = now.Add(d / 2)
			}
		}
	} else if !now.Before(f.due) {
		f.adjust(s, k, now)
		f.at, f.counted, f.due = now, f.symbols, time.Time{}
	}
	return earlier(earlier(next, f.due), f.calm.until)
}
