package tsubasa

import "time"

const (
	fecHARQ       = 1
	harqGroups    = 4096
	harqBytes     = 8 << 20
	harqLifetime  = 400 * time.Millisecond
	harqSettle    = 50 * time.Millisecond
	harqCopyDelay = 20 * time.Millisecond
	harqCopies    = 2
	harqAttempts  = 3
	harqBatch     = 32
	harqEntrySize = 4 + 2 + 1 // generation, received symbols, attempt
)

// A repair request identifies a generation, how many independent symbols
// have arrived, and an attempt. Both copies of a request get one answer.
type repairHistory struct {
	records []sentGroup
	bytes   int
	tokens  float64
	loss    int
}

type sentGroup struct {
	id                    uint32
	at                    time.Time
	packets               [][]byte
	bytes, next, answered int
}

func (h *repairHistory) expire(now time.Time) {
	for len(h.records) != 0 {
		first := &h.records[0]
		if len(h.records) <= harqGroups && h.bytes <= harqBytes && now.Sub(first.at) < 2*harqLifetime {
			break
		}
		h.bytes -= first.bytes
		*first = sentGroup{}
		h.records = h.records[1:]
	}
}

func (h *repairHistory) keep(id uint32, packets [][]byte, repairs int, now time.Time) {
	g := sentGroup{id: id, packets: packets, next: repairs, at: now}
	for _, b := range packets {
		g.bytes += len(b)
	}
	h.records = append(h.records, g)
	h.bytes += g.bytes
	h.tokens = min(maxRepairTokens, h.tokens+float64(len(packets))/2)
	h.expire(now)
}

func groupRepair(s *session, id uint32, packets [][]byte, index int) []byte {
	seed := repairSeed(id, index)
	data := encodeRepair(packets, seed, true)
	k := len(packets)
	var b []byte
	// A short repair does not carry its coded length. Use the long header
	// only when the repair can actually be padded above the window.
	pad := s.inWindow(s.wire.overhead()+shortFECRepairHeaderSize+len(data)) && s.avoidHigh < s.wireSize()
	if s.wire.caps&capShort != 0 && !pad && index < maxShortFECGroup && k <= maxShortFECGroup {
		b = be.AppendUint16([]byte{frameShortFECRepair}, uint16(id))
		b = append(b, byte(k-1), byte(index))
	} else {
		b = be.AppendUint16(be.AppendUint32([]byte{frameFECRepair}, id), uint16(k))
		b = be.AppendUint32(be.AppendUint16(b, uint16(len(data))), seed)
	}
	return append(b, data...)
}

func (h *repairHistory) answer(s *session, b []byte, now time.Time) {
	h.expire(now)
	if len(h.records) == 0 || len(b) == 0 || int(b[0])*harqEntrySize > len(b)-1 {
		return
	}
	r := cursor{b: b[1:]}
	for entries := b[0]; entries > 0 && h.tokens >= 1; entries-- {
		id, have, attempt := r.u32(), r.u16(), int(r.u8())
		i := id - h.records[0].id
		if i >= uint32(len(h.records)) {
			continue
		}
		g := &h.records[i]
		if attempt < g.answered {
			continue
		}
		n := len(g.packets) - have
		if h.loss >= 3*fecLossScale/100 {
			n++
		}
		if attempt != 0 {
			n++
		}
		n = min(int(h.tokens), max(n, 1))
		g.answered = attempt + 1
		for ; n > 0; n-- {
			s.emit(groupRepair(s, id, g.packets, g.next))
			g.next++
			h.tokens--
		}
	}
}

type groupRequest struct {
	at          time.Time
	try, copies byte
}

type delayWindow struct {
	recent, previous time.Duration
	count            int
}

func (d *delayWindow) advance() {
	if d.count++; d.count >= 512 {
		d.previous, d.recent, d.count = d.recent, 0, 0
	}
}

func (d *delayWindow) wait() time.Duration {
	return max(d.recent, d.previous) * 9 / 8
}

func (s *session) groupWaitTime() time.Duration {
	wait := 60 * time.Millisecond
	for _, p := range s.paths {
		if p != nil {
			wait = max(wait, 2*p.tx.roundTrip.value())
		}
	}
	return wait
}

func (s *session) scanGroups(now, next time.Time) time.Time {
	g := s.group
	if !g.peerHARQ || g.history == nil || len(g.order) == 0 {
		return next
	}
	if g.scan.IsZero() || now.Before(g.scan) {
		return earlier(next, g.scan)
	}
	g.scan = time.Time{}
	if g.requests == nil {
		g.requests = make(map[uint32]groupRequest)
	}
	wait := s.groupWaitTime()
	wire := []byte{frameNack, 0}
	newest := uint32(s.recvGroup)
	low := newest
	for _, id := range g.order {
		if id < low {
			low = id
		}
	}
	if newest-low > 4*harqGroups {
		low = newest - 4*harqGroups
	}
	var live map[uint32]groupRequest
	for id, seen := low, 0; id <= newest && seen < 256; id++ {
		if id < low {
			break
		}
		entry := s.groups[id]
		if entry != nil && entry.complete() || entry == nil && g.retired[id] {
			continue
		}
		seen++
		have := 0
		if entry != nil {
			have = entry.received + len(entry.parity)
		}
		if newest-id < 2 {
			if entry == nil {
				continue
			}
			if due := entry.last.Add(harqSettle); now.Before(due) {
				g.by(due)
				continue
			}
		}
		if following := s.groups[id+2]; following != nil {
			if due := following.created.Add(g.late.wait()); now.Before(due) {
				g.by(due)
				continue
			}
		}
		req := g.requests[id]
		if req.try >= harqAttempts {
			if live == nil {
				live = make(map[uint32]groupRequest)
			}
			live[id] = req
			continue
		}
		due := req.at.Add(wait)
		if req.copies == 1 {
			due = req.at.Add(harqCopyDelay)
		}
		if !now.Before(due) {
			if req.copies >= harqCopies {
				req.try++
				req.copies = 0
			}
			if req.try < harqAttempts {
				wire = append(be.AppendUint16(be.AppendUint32(wire, id), uint16(have)), req.try)
				wire[1]++
				if wire[1] == harqBatch {
					s.emit(wire)
					wire = []byte{frameNack, 0}
				}
				req.at = now
				req.copies++
				due = now.Add(wait)
				if req.copies == 1 {
					due = now.Add(harqCopyDelay)
				}
			}
		}
		if req.try < harqAttempts {
			g.by(due)
		}
		if live == nil {
			live = make(map[uint32]groupRequest)
		}
		live[id] = req
	}
	g.requests = live
	if len(wire) > nackHeaderSize {
		s.emit(wire)
	}
	return earlier(next, g.scan)
}

func (g *groupFEC) by(at time.Time) {
	if g.scan.IsZero() || at.Before(g.scan) {
		g.scan = at
	}
}
