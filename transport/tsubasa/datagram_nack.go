package tsubasa

import "time"

const (
	nackInterval   = 12 * time.Millisecond
	nackHeaderSize = 1 + 1         // type, entry count
	nackEntrySize  = 2 + 2 + 2 + 1 // request ID, last source, span, count
	maxNackSymbols = 16
	maxNackSpan    = 256
)

type repairRequest struct {
	round, sent      time.Time
	through, symbols uint64
	id               uint16
	previous         []byte
}

// Repeat each group once with the same request ID.
func (d *datagramDecoder) requestMore(s *session, now, next time.Time) time.Time {
	if len(d.slots) == 0 {
		return next
	}
	for i := len(d.gaps) - 1; i >= 0; i-- {
		if now.Sub(d.gaps[i].at) >= sourceLifetime {
			d.discard(d.gaps[i].number + 1)
			break
		}
	}
	r := &d.request
	if len(d.gaps) == 0 {
		r.previous = nil
		if due := d.heard.Add(sourceLifetime); now.Before(due) {
			return earlier(next, due)
		}
		d.clear()
		return next
	}
	wait := max(nackInterval, max(d.late, d.previous)*9/8)
	due := d.gaps[0].at.Add(wait)
	if retry := r.sent.Add(nackInterval); retry.After(due) {
		due = retry
	}
	if now.Before(due) {
		return earlier(next, due)
	}
	var slowest time.Duration
	for i, p := range s.paths {
		if p != nil && s.activePaths&(1<<i) != 0 {
			slowest = max(slowest, p.tx.roundTrip.value())
		}
	}
	if now.Sub(r.round) > slowest+2*nackInterval {
		r.round, r.through = now, 0
	}
	i := d.gapIndex(r.through + 1)
	end := min(len(d.gaps)-len(d.rows), i+max(maxNackSymbols, int(d.symbols-r.symbols)))
	r.sent, r.symbols = now, d.symbols
	buf := append([]byte{frameNack, 0}, r.previous...)
	start := len(buf)
	for i < end && now.Sub(d.gaps[i].at) >= wait && len(buf)+nackEntrySize <= s.payloadLimit() {
		first := d.gaps[i].number
		j := i + 1
		for j < min(i+maxNackSymbols, end) && d.gaps[j].number-first < maxNackSpan && now.Sub(d.gaps[j].at) >= wait {
			j++
		}
		r.id++
		r.through = d.gaps[j-1].number
		buf = be.AppendUint16(buf, r.id)
		buf = be.AppendUint16(buf, uint16(r.through))
		buf = be.AppendUint16(buf, uint16(r.through-first+1))
		buf = append(buf, byte(j-i))
		i = j
	}
	r.previous = buf[start:]
	if len(buf) > nackHeaderSize {
		buf[1] = byte((len(buf) - nackHeaderSize) / nackEntrySize)
		s.emit(buf)
	}
	return earlier(next, now.Add(nackInterval))
}

func (e *datagramEncoder) answer(s *session, b []byte, now time.Time) {
	if len(e.slots) == 0 || len(b) == 0 || int(b[0])*nackEntrySize > len(b)-1 {
		return
	}
	m := s.datagramModel().isolated()
	r := cursor{b: b[1:]}
	for i := 0; i < int(b[0]); i++ {
		id, low, span, need := uint16(r.u16()), uint16(r.u16()), r.u16(), int(r.u8())
		if int16(id-e.answered) <= 0 || span > maxNackSpan || need > maxNackSymbols || need < 1 || need > span {
			continue
		}
		n := float64(need) + m.repairs(float64(need), .05)
		if n > e.tokens {
			continue
		}
		e.answered = id
		e.tokens -= n
		last := e.next - 1 - uint64(uint16(e.next-1)-low)
		for j := 0; j < int(n); j++ {
			if !e.emitRepair(s, last, span, n/float64(span), maxRepairReads, now) {
				break
			}
		}
	}
}
