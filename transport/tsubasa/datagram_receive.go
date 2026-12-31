package tsubasa

import (
	"sort"
	"time"
)

type datagramDecoder struct {
	sourceWindow
	scratch        []byte
	gaps           []arrivalMark
	rows           []*datagramRow
	low            uint64
	heard          time.Time
	symbols        uint64
	late, previous time.Duration
	request        repairRequest
}

// A row only keeps coefficients of missing packets. The pivot is the
// smallest packet number in the row and its coefficient is always one.
type datagramRow struct {
	pivot   uint64
	unknown map[uint64]byte
	symbol  []byte
	parity  fecParity
}

func (r *datagramRow) remove(other *datagramRow) {
	scale := r.unknown[other.pivot]
	if scale == 0 {
		return
	}
	f := fecTables()
	mul := &f.product[scale]
	for n, c := range other.unknown {
		r.unknown[n] ^= mul[c]
		if r.unknown[n] == 0 {
			delete(r.unknown, n)
		}
	}
	r.symbol = extendSymbol(r.symbol, len(other.symbol))
	f.addScaled(&r.parity, r.symbol, other.symbol, scale)
}

func (r *datagramRow) subtract(x *codedSource, scale byte) {
	width := max(len(r.symbol), len(x.body)+symbolLengthSize)
	if size := cap(x.body) + symbolLengthSize; size > cap(r.symbol) {
		r.symbol = extendSymbol(r.symbol, size)
	}
	r.symbol = r.symbol[:width]
	f := fecTables()
	f.addLength(r.symbol, len(x.body), scale)
	f.addScaled(&r.parity, r.symbol[symbolLengthSize:cap(r.symbol)], x.body[:cap(x.body)], scale)
}

func (d *datagramDecoder) insert(r *datagramRow) {
	for _, prev := range d.rows {
		r.remove(prev)
	}
	if len(r.unknown) == 0 {
		return
	}
	r.pivot = ^uint64(0)
	for n := range r.unknown {
		r.pivot = min(r.pivot, n)
	}
	f := fecTables()
	if factor := f.inverse[r.unknown[r.pivot]]; factor != 1 {
		mul := &f.product[factor]
		for n, x := range r.unknown {
			r.unknown[n] = mul[x]
		}
		f.scale(&r.parity, r.symbol, factor, &d.scratch)
	}
	for _, prev := range d.rows {
		prev.remove(r)
	}
	d.rows = append(d.rows, r)
}

func (d *datagramDecoder) gapIndex(n uint64) int {
	return sort.Search(len(d.gaps), func(i int) bool { return d.gaps[i].number >= n })
}

func (d *datagramDecoder) discard(before uint64) {
	d.low = max(d.low, before)
	d.gaps = d.gaps[d.gapIndex(before):]
	for i := len(d.rows) - 1; i >= 0; i-- {
		if d.rows[i].pivot < before {
			d.dropRow(i)
		}
	}
}

func (d *datagramDecoder) dropRow(i int) {
	last := len(d.rows) - 1
	d.rows[i], d.rows[last] = d.rows[last], nil
	d.rows = d.rows[:last]
}

func (d *datagramDecoder) skipTo(n uint64, now time.Time) {
	if n <= d.next {
		return
	}
	if n-d.next > maxGaps {
		d.next = n - maxGaps
		d.clear()
		d.discard(d.next)
	}
	for d.next < n {
		d.gaps = append(d.gaps, arrivalMark{d.push(nil, now), now})
	}
	if len(d.gaps) > maxGaps {
		d.discard(d.gaps[len(d.gaps)-maxGaps].number)
	}
}

func (d *datagramDecoder) fill(n uint64, b []byte) time.Time {
	if x := d.get(n); x != nil {
		x.body = cloneSource(b)
	}
	i := d.gapIndex(n)
	if i == len(d.gaps) || d.gaps[i].number != n {
		return time.Time{}
	}
	since := d.gaps[i].at
	d.gaps = append(d.gaps[:i], d.gaps[i+1:]...)
	return since
}

func (d *datagramDecoder) recovered() (out [][]byte) {
	var solved []*datagramRow
	for i := len(d.rows) - 1; i >= 0; i-- {
		if len(d.rows[i].unknown) == 1 {
			solved = append(solved, d.rows[i])
			d.dropRow(i)
		}
	}
	if len(solved) > 1 {
		sort.Slice(solved, func(i, j int) bool { return solved[i].pivot < solved[j].pivot })
	}
	for _, r := range solved {
		size := int(be.Uint16(r.symbol))
		if size == 0 || size > len(r.symbol)-symbolLengthSize {
			continue
		}
		b := r.symbol[symbolLengthSize:]
		b = b[:size:size]
		d.fill(r.pivot, b)
		out = append(out, b)
	}
	return
}

// On receipt of a late original, substitute it into the reduced rows.
// Only the row that used it as a pivot needs a new pivot.
func (d *datagramDecoder) source(seq uint32, b []byte, now time.Time) (bool, [][]byte) {
	n := nearest(uint64(seq), d.next-1, 24)
	if n >= d.next {
		d.skipTo(n, now)
		d.push(cloneSource(b), now)
		return true, nil
	}
	x := d.get(n)
	if x == nil {
		return true, nil
	}
	if x.body != nil {
		return false, nil
	}
	since := d.fill(n, b)
	if since.IsZero() {
		return true, nil
	}
	d.late = max(d.late, now.Sub(since))
	var moved *datagramRow
	for i := len(d.rows) - 1; i >= 0; i-- {
		r := d.rows[i]
		if scale := r.unknown[n]; scale != 0 {
			r.subtract(x, scale)
			delete(r.unknown, n)
			if r.pivot == n {
				moved = r
				d.dropRow(i)
			}
		}
	}
	if moved != nil {
		d.insert(moved)
	}
	return true, d.recovered()
}

func (d *datagramDecoder) repair(last, code uint16, b []byte, now time.Time) [][]byte {
	n := nearest(uint64(last), d.next-1, 16)
	span := sourceCount(code)
	if span == 0 || len(b) < symbolLengthSize || n >= d.next+maxGaps {
		return nil
	}
	d.skipTo(n+1, now)
	i := d.gapIndex(n + 1 - uint64(span))
	if i == len(d.gaps) || d.gaps[i].number > n {
		return nil
	}
	size := symbolLengthSize + sourceCapacity(len(b)-symbolLengthSize)
	r := &datagramRow{unknown: make(map[uint64]byte), symbol: make([]byte, size)}
	copy(r.symbol, b)
	valid := true
	sum := fecTables().startSum(&r.parity, r.symbol, len(b)-symbolLengthSize)
	selectSources(last, code, func(back uint64, scale byte) {
		id := n - back
		x := d.get(id)
		switch {
		case x == nil || x.body == nil && id < d.low:
			valid = false
		case x.body == nil:
			r.unknown[id] = scale
		default:
			r.symbol = sum.addSource(r.symbol, 0, x, scale)
		}
	})
	sum.finish()
	r.symbol = r.symbol[:symbolLengthSize+sum.width]
	if !valid {
		return nil
	}
	d.insert(r)
	return d.recovered()
}

func (s *session) receiveProtected(kind byte, b []byte, now time.Time) {
	// Both frame bodies must contain data beyond the longer REPAIR fields.
	if len(b) <= repairFieldsSize || len(b) > maxDatagram {
		return
	}
	d := &s.along.decoder
	if d.next == 0 {
		d.next = 1 << 24
	}
	d.heard = now
	d.symbols++
	if d.symbols%lateWindow == 0 {
		d.previous, d.late = d.late, 0
	}
	r := cursor{b: b}
	var recovered [][]byte
	if kind == frameSource {
		var first bool
		n := r.u24()
		first, recovered = d.source(n, r.b, now)
		if first {
			s.receiveData(r.b[0]&frameTypeMask, r.b[1:], now)
		}
	} else {
		last, code := r.u16(), r.u16()
		recovered = d.repair(uint16(last), uint16(code), r.b, now)
	}
	for _, inner := range recovered {
		s.receiveData(inner[0]&frameTypeMask, inner[1:], now)
	}
	s.reschedule()
}
