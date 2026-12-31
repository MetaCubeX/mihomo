package tsubasa

import "time"

const (
	udpSoon         = 8 * time.Millisecond
	udpLate         = 25 * time.Millisecond
	udpCover        = 60 * time.Millisecond
	maxRepairTokens = 256
	maxRepairReads  = 32
)

type datagramEncoder struct {
	sourceWindow
	parity               fecParity
	starts               [3]uint64
	last, calculated     time.Time
	gap                  time.Duration
	run, previous        float64
	share, credit, reads float64
	open, extra          bool
	repairs              []repairMark
	coded                uint64
	seed, answered       uint16
	tokens               float64
}

type repairMark struct {
	at   time.Time
	next uint64
}

func (e *datagramEncoder) interval() time.Duration {
	if e.gap >= udpSoon {
		return stripePause
	}
	return min(udpSoon, max(stripePause, e.gap*5/4))
}

func (e *datagramEncoder) adjust(now time.Time, s *session) {
	short := float64(e.countAfter(now.Add(-udpSoon), &e.starts[0]))
	long := float64(e.countAfter(now.Add(-40*time.Millisecond), &e.starts[1]))
	e.run = max(short, e.run*(1-1/(2*e.run+8)))
	if now.Sub(e.calculated) < time.Millisecond && e.run < e.previous*1.125 {
		return
	}
	e.calculated, e.previous = now, e.run
	model := s.datagramModel()
	e.budget(model, max(long, e.run))
}

// Budget both the first 8 ms and the full 40 ms reordering window. A
// long uncongested transfer also gets protection against isolated losses.
func (e *datagramEncoder) budget(m lossModel, long float64) {
	early := m.repairs(e.run, min(.002*e.run, .02)) / e.run
	late := m.repairs(long, min(.0001*long, .001)) / long
	share := max(early, late)
	if e.run > 16 && !m.congested {
		share = max(share, m.isolated().repairs(16, .01)/16)
	}
	e.share = min(share, max(1., max(16/e.run, 2*m.rate/(1-m.rate))))
	e.reads = min(maxRepairReads, 800/e.run)
}

func (e *datagramEncoder) encode(last uint64, count int, share, reads float64) []byte {
	if count < 1 {
		return nil
	}
	latest := e.get(last)
	if latest == nil {
		return nil
	}
	if last != e.coded {
		e.seed, e.coded = 0, last
	}
	code := sourcePattern(count, int(last-e.first)+1, share, reads) | e.seed&seedMask
	e.seed++
	// The newest packet is always selected. Older ones can still grow the symbol.
	b := make([]byte, 1, repairHeaderSize+symbolLengthSize+cap(latest.body))
	b[0] = frameRepair
	b = be.AppendUint16(be.AppendUint16(b, uint16(last)), code)
	width := len(latest.body)
	f := fecTables()
	selectSources(uint16(last), code, func(back uint64, scale byte) {
		x := e.get(last - back)
		width = max(width, len(x.body))
		b = extendSymbol(b, repairHeaderSize+symbolLengthSize+cap(x.body))
		f.addSource(&e.parity, b[repairHeaderSize:], x, scale)
	})
	return b[:repairHeaderSize+symbolLengthSize+width]
}

func (e *datagramEncoder) emitRepair(s *session, last uint64, count int, share, reads float64, now time.Time) bool {
	b := e.encode(last, max(1, count), share, reads)
	if b == nil {
		return false
	}
	if len(b)+s.wire.overhead() > s.deliveryMTU() {
		// The path shrank after these symbols went out. Reusing the
		// same window would keep producing undeliverable repairs.
		e.first = last + 1
		return false
	}
	if !s.emit(b) {
		return false
	}
	if last+1 != e.next {
		return true // an older NACK does not protect the current tail
	}
	for len(e.repairs) > 0 && now.Sub(e.repairs[0].at) > udpSoon+stripePause {
		e.repairs = e.repairs[1:]
	}
	e.repairs = append(e.repairs, repairMark{now, e.next})
	return true
}

func (s *session) sendProtected(frames [][]byte, now time.Time) {
	e := &s.along.encoder
	if e.last.IsZero() {
		e.tokens = maxRepairTokens
		if s.wantReports > fastReportInterval {
			s.wantReports = fastReportInterval
			s.requestReports()
		}
	}
	e.gap = max(min(now.Sub(e.last), udpLate), e.gap-e.gap/16)
	e.last = now
	for i, b := range frames {
		n := e.push(b, now)
		h := append24(make([]byte, 1, len(b)+sourceHeaderSize), uint32(n))
		h[0] = frameSource
		s.emit(append(h, b...))
		e.adjust(now, s)
		e.credit += e.share
		for e.credit >= 1 {
			e.credit--
			// Leave enough room for all fragments of the original datagram.
			if cap(s.out)-len(s.out) <= len(frames)-i-1 {
				continue
			}
			k := e.countAfter(now.Add(-udpCover), &e.starts[2])
			e.emitRepair(s, n, k, e.share, e.reads, now)
		}
	}
	e.tokens = min(float64(maxRepairTokens), e.tokens+float64(len(frames))/2)
	e.open, e.extra = true, false
	s.reschedule()
}

// A repair that preceded the last packet cannot protect it. Inspect
// successively longer suffixes of this burst and cover the largest deficit.
func (e *datagramEncoder) tail(m lossModel) int {
	n := max(1, e.countAfter(e.last.Add(-udpSoon), &e.starts[0]))
	missing, i := 0, len(e.repairs)
	for k := 1; k <= n; k += 1 + k/4 {
		for i > 0 && e.repairs[i-1].next > e.next-uint64(k) {
			i--
		}
		want := m.repairs(float64(k), min(.002*float64(k), .01))
		missing = max(missing, int(min(16., want))-(len(e.repairs)-i))
	}
	return missing
}

func (e *datagramEncoder) flush(s *session, now, next time.Time) time.Time {
	if len(e.slots) == 0 {
		return next
	}
	if e.open {
		if due := e.last.Add(e.interval()); now.Before(due) {
			return earlier(next, due)
		}
		e.open, e.credit = false, 0
		m := s.datagramModel()
		k := max(1, e.countAfter(e.last.Add(-udpCover), &e.starts[2]))
		n := e.tail(m)
		for i := 0; i < n; i++ {
			e.emitRepair(s, e.next-1, k, e.share+float64(n)/float64(k), e.reads, now)
		}
		e.extra = m.repairs(1, .002) > 0
	}
	if e.extra {
		if due := e.last.Add(udpLate); now.Before(due) {
			return earlier(next, due)
		}
		e.extra = false
		e.emitRepair(s, e.next-1, e.countAfter(e.last.Add(-udpCover), &e.starts[2]), e.share, e.reads, now)
	}
	if due := e.last.Add(sourceLifetime); now.Before(due) {
		return earlier(next, due)
	}
	e.clear()
	e.repairs = nil
	return next
}
