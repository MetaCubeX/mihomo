package tsubasa

import (
	"math"
	"time"
)

const (
	maxFECGroup              = 1024
	maxShortFECGroup         = 1 << 8
	fecDataHeaderSize        = 1 + 4 + 2                 // type, generation, index
	fecRepairHeaderSize      = fecDataHeaderSize + 2 + 4 // length, seed
	shortFECDataHeaderSize   = 1 + 2 + 1
	shortFECRepairHeaderSize = shortFECDataHeaderSize + 1 // repair index

	groupSize       = 16
	minBurstRepairs = 3
	fecLossScale    = 1_000_000 // parts per million
	groupWait       = 25 * time.Millisecond
	fecRest         = 1 << 1
	fecKeep         = 1 << 2
	fecWide         = 1 << 3
)

func (c *Config) fecDefaults() {
	if c.FECGen == 0 {
		c.FECGen = groupSize
	}
	if c.FECMax == 0 {
		c.FECMax = c.FECGen
	}
	if c.FECTarget == 0 {
		c.FECTarget = .001
	}
	if c.FECFlush == 0 {
		c.FECFlush = groupWait
	}
	if c.FECAdapt == 0 {
		c.FECAdapt = 2 * time.Second
	}
}

// Peers without CapAlong use generations. Protect sparse traffic at
// once, with one extra repair delayed beyond the initial burst.
type groupFEC struct {
	size        int
	interval    time.Duration
	feedback    groupFeedback
	history     *repairHistory
	peerHARQ    bool
	order, past []uint32
	retired     map[uint32]bool
	pending     []*generation
	requests    map[uint32]groupRequest
	scan        time.Time
	late        delayWindow

	id                    uint32
	packets               [][]byte
	first, last, alone    time.Time
	gap                   time.Duration
	delayed               []delayedRepair
	redundancy            int
	requested, wide, rest bool
	sampled               time.Time
	sent                  int
	rate                  float64
}

type delayedRepair struct {
	due  time.Time
	data []byte
}

func (g *groupFEC) configure(b []byte) {
	r := cursor{b: b}
	n, loss, flags := r.u16(), r.u16(), r.u8()
	if r.bad {
		return
	}
	g.peerHARQ = flags&fecHARQ != 0
	n = min(g.size, n)
	if g.history != nil && flags&fecKeep == 0 {
		g.history.loss = int((int64(loss)*fecLossScale + math.MaxUint16/2) / math.MaxUint16)
	}
	if flags&fecKeep != 0 {
		g.redundancy = max(g.redundancy, n)
	} else {
		g.redundancy, g.requested = n, true
	}
	g.wide, g.rest = flags&(fecWide|fecRest) != 0, flags&fecRest != 0
}

func (g *groupFEC) limit(n int, now time.Time) int {
	elapsed := now.Sub(g.sampled) / g.interval
	if elapsed > 32 {
		g.sampled, g.rate, g.sent = now, 0, 0
	} else {
		for ; elapsed > 0; elapsed-- {
			g.rate += (float64(g.sent) - g.rate) / 4
			g.sent = 0
			g.sampled = g.sampled.Add(g.interval)
		}
	}
	g.sent += n
	if g.wide && g.rate >= 16 {
		return max(128, g.size)
	}
	if g.rest && len(g.packets) == 0 {
		return 0
	}
	return g.size
}

func (g *groupFEC) deadline() time.Time {
	return earlier(g.first.Add(g.interval), g.last.Add(max(g.interval/2, g.gap*5/4)))
}

func (g *groupFEC) send(s *session, frames [][]byte, size int, now time.Time) {
	limit := g.limit(len(frames), now)
	if limit == 0 {
		for _, p := range frames {
			// Omitting the FEC header can put a short DATA back in
			// the drop window. It needs a length before it can be padded.
			if p[0] == frameShortData && s.inWindow(s.wire.overhead()+len(p)) {
				h := be.AppendUint16([]byte{frameData}, uint16(len(p)-shortDataHeaderSize))
				p = append(be.AppendUint32(h, s.sendSeq-1), p[shortDataHeaderSize:]...)
			}
			s.emit(p)
		}
		return
	}
	if gap := now.Sub(g.last); gap >= g.interval {
		g.gap = 0
	} else {
		g.gap = max(gap, g.gap-g.gap/16)
	}
	g.last = now
	// The fast path has 100 ms of credit at 64 KiB/s.
	until := g.alone
	if until.Before(now) {
		until = now
	}
	until = until.Add(time.Duration(size) * time.Second / (64 << 10))
	sparse := limit == g.size && !until.After(now.Add(100*time.Millisecond))
	if sparse {
		g.alone = until
	}
	for _, p := range frames {
		if len(g.packets) == 0 {
			g.first = now
		}
		var h []byte
		if s.wire.caps&capShort != 0 {
			h = append(be.AppendUint16([]byte{frameShortFECData}, uint16(g.id)), byte(len(g.packets)))
		} else {
			h = be.AppendUint16(be.AppendUint32([]byte{frameFECData}, g.id), uint16(len(g.packets)))
		}
		s.emit(append(h, p...))
		g.packets = append(g.packets, p)
		if len(g.packets) >= limit {
			g.finish(s, now, false)
		}
	}
	if len(g.packets) > 0 && (sparse || !now.Add(g.gap).Before(g.first.Add(g.interval))) {
		g.finish(s, now, sparse)
	}
	s.reschedule()
}

func (g *groupFEC) finish(s *session, now time.Time, sparse bool) {
	k, n := len(g.packets), g.redundancy
	if !g.requested && k <= 4 {
		n = max(n, minBurstRepairs)
	}
	if sparse {
		n++
	}
	if g.history != nil {
		g.history.keep(g.id, g.packets, n, now)
	}
	for i := 0; i < n; i++ {
		b := groupRepair(s, g.id, g.packets, i)
		if sparse && i == n-1 {
			g.delayed = append(g.delayed, delayedRepair{now.Add(g.interval), b})
		} else {
			s.emit(b)
		}
	}
	g.id++
	g.packets = nil
}

func (g *groupFEC) flush(s *session, now, next time.Time) time.Time {
	if h := g.history; h != nil {
		h.expire(now)
		if len(h.records) > 0 {
			next = earlier(next, h.records[len(h.records)-1].at.Add(2*harqLifetime))
		}
	}
	for len(g.delayed) > 0 {
		p := g.delayed[0]
		if now.Before(p.due) {
			next = earlier(next, p.due)
			break
		}
		s.emit(p.data)
		g.delayed[0] = delayedRepair{}
		g.delayed = g.delayed[1:]
	}
	if len(g.packets) > 0 {
		if due := g.deadline(); now.Before(due) {
			return earlier(next, due)
		}
		g.finish(s, now, false)
	}
	return next
}

func (d *datagrams) retireGroups(now time.Time) {
	g := d.group
	limit := 64
	if g.history != nil {
		limit = harqGroups
	}
	for len(g.order) > 0 {
		id := g.order[0]
		entry := d.groups[id]
		if len(g.order) <= limit && (g.history == nil || now.Sub(entry.created) < harqLifetime) {
			return
		}
		g.order = g.order[1:]
		g.feedback.finish(entry)
		d.release(entry)
		delete(d.groups, id)
		if g.retired == nil {
			g.retired = make(map[uint32]bool)
		}
		g.retired[id] = true
		g.past = append(g.past, id)
		if len(g.past) > 4*limit {
			delete(g.retired, g.past[0])
			g.past = g.past[1:]
		}
	}
}

func (s *session) maintainGroups(now, next time.Time) time.Time {
	g := s.group
	if g.feedback.at.IsZero() {
		g.feedback.begin(s, now)
	}
	s.datagrams.retireGroups(now)
	if g.history != nil && len(g.order) > 0 {
		last := s.groups[g.order[len(g.order)-1]]
		next = earlier(next, last.created.Add(harqLifetime))
	}
	for len(g.pending) > 0 {
		item := g.pending[0]
		if due := item.solved.Add(200 * time.Millisecond); now.Before(due) {
			next = earlier(next, due)
			break
		}
		g.feedback.finish(item)
		g.pending[0] = nil
		g.pending = g.pending[1:]
	}
	next = s.scanGroups(now, next)
	return g.feedback.round(s, now, next)
}
