package tsubasa

import (
	"sort"
	"time"

	"golang.org/x/exp/slices"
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

// Columns follow d.gaps in packet order. Gaps added after a row arrived
// have implicit zero coefficients. The first nonzero entry is the pivot.
type datagramRow struct {
	pivot   int
	unknown []byte
	symbol  []byte
}

func (r *datagramRow) remove(other *datagramRow, p *fecParity) {
	i := other.pivot
	if i >= len(r.unknown) || r.unknown[i] == 0 {
		return
	}
	scale := r.unknown[i]
	f := fecTables()
	r.unknown = extendSymbol(r.unknown, len(other.unknown))
	f.addScaled(p, r.unknown[i:], other.unknown[i:], scale)
	r.symbol = extendSymbol(r.symbol, len(other.symbol))
	f.addScaled(p, r.symbol, other.symbol, scale)
}

func (r *datagramRow) solved() bool {
	for _, c := range r.unknown[r.pivot+1:] {
		if c != 0 {
			return false
		}
	}
	return true
}

func (r *datagramRow) subtract(src []byte, scale byte, p *fecParity) {
	width := max(len(r.symbol), len(src)+symbolLengthSize)
	if size := cap(src) + symbolLengthSize; size > cap(r.symbol) {
		r.symbol = extendSymbol(r.symbol, size)
	}
	r.symbol = r.symbol[:width]
	f := fecTables()
	f.addLength(r.symbol, len(src), scale)
	f.addScaled(p, r.symbol[symbolLengthSize:cap(r.symbol)], src[:cap(src)], scale)
}

func (d *datagramDecoder) insert(r *datagramRow) {
	for _, prev := range d.rows {
		r.remove(prev, &d.parity)
	}
	r.pivot = 0
	for r.pivot < len(r.unknown) && r.unknown[r.pivot] == 0 {
		r.pivot++
	}
	if r.pivot == len(r.unknown) {
		return
	}
	f := fecTables()
	if factor := f.inverse[r.unknown[r.pivot]]; factor != 1 {
		f.scale(&d.parity, r.unknown[r.pivot:], factor, &d.scratch)
		f.scale(&d.parity, r.symbol, factor, &d.scratch)
	}
	for _, prev := range d.rows {
		prev.remove(r, &d.parity)
	}
	d.rows = append(d.rows, r)
}

func (d *datagramDecoder) gapIndex(n uint64) int {
	return sort.Search(len(d.gaps), func(i int) bool { return d.gaps[i].number >= n })
}

func (d *datagramDecoder) discard(before uint64) {
	d.low = max(d.low, before)
	n := d.gapIndex(before)
	d.gaps = d.gaps[n:]
	for i := len(d.rows) - 1; i >= 0; i-- {
		r := d.rows[i]
		if r.pivot < n {
			d.dropRow(i)
			continue
		}
		r.pivot -= n
		r.unknown = r.unknown[n:]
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
		d.gaps = append(d.gaps, arrivalMark{d.next, now})
		x := d.advance(now)
		x.body = x.body[:0]
	}
	if len(d.gaps) > maxGaps {
		d.discard(d.gaps[len(d.gaps)-maxGaps].number)
	}
}

// Only check recent source lengths when a slot is about to shrink.
func (d *datagramDecoder) usedRecently(size int) bool {
	for n := d.next; n > d.first && d.next-n < recentSources; {
		n--
		if sourceCapacity(len(d.slot(n).body)) >= size {
			return true
		}
	}
	return false
}

// Keep room for mixed sizes until the slot held two smaller packets
// and no recent source needs it. Release oversized buffers immediately.
func (d *datagramDecoder) keep(x *codedSource, b []byte) []byte {
	size, room := sourceCapacity(len(b)), cap(x.body)
	shrink := room > size && (room > sourceCapacity(DefaultMTU) ||
		room > sourceCapacity(len(x.body)) && !d.usedRecently(room))
	if room < size || shrink {
		x.body = make([]byte, len(b), size)
	} else {
		x.body = x.body[:len(b)]
		pad := x.body[len(b):size]
		for i := range pad {
			pad[i] = 0
		}
	}
	copy(x.body, b)
	// Elimination may read the padding, but never the rest of the slot.
	return x.body[:len(b):size]
}

func (d *datagramDecoder) fill(n uint64, b []byte) time.Time {
	if x := d.get(n); x != nil {
		b = d.keep(x, b)
	}
	col := d.gapIndex(n)
	if col == len(d.gaps) || d.gaps[col].number != n {
		return time.Time{}
	}
	since := d.gaps[col].at
	d.gaps = append(d.gaps[:col], d.gaps[col+1:]...)
	// Delete the same column from every row. For a late original, first
	// subtract its contribution and reinsert the row that lost its pivot.
	var moved *datagramRow
	for i := len(d.rows) - 1; i >= 0; i-- {
		r := d.rows[i]
		if col >= len(r.unknown) {
			continue
		}
		if c := r.unknown[col]; c != 0 {
			r.subtract(b, c, &d.parity)
		}
		r.unknown = append(r.unknown[:col], r.unknown[col+1:]...)
		switch {
		case r.pivot > col:
			r.pivot--
		case r.pivot == col:
			moved = r
			d.dropRow(i)
		}
	}
	if moved != nil {
		d.insert(moved)
	}
	return since
}

func (d *datagramDecoder) recovered() [][]byte {
	// Keep the solved rows in the vacated tail until we have delivered
	// them in packet order. Only the unsolved prefix needs column updates.
	keep := len(d.rows)
	for i := keep - 1; i >= 0; i-- {
		if d.rows[i].solved() {
			keep--
			d.rows[i], d.rows[keep] = d.rows[keep], d.rows[i]
		}
	}
	if keep == len(d.rows) {
		return nil
	}
	solved := d.rows[keep:]
	d.rows = d.rows[:keep]
	slices.SortFunc(solved, func(a, b *datagramRow) int { return a.pivot - b.pivot })
	out := make([][]byte, 0, len(solved))
	for i, r := range solved {
		solved[i] = nil
		// Each packet already delivered removed one earlier column.
		n := d.gaps[r.pivot-len(out)].number
		out = d.appendRecovered(out, n, r.symbol)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (d *datagramDecoder) appendRecovered(out [][]byte, n uint64, symbol []byte) [][]byte {
	size := int(be.Uint16(symbol))
	if size == 0 || size > len(symbol)-symbolLengthSize {
		return out
	}
	b := symbol[symbolLengthSize:]
	b = b[:size:size]
	d.fill(n, b)
	return append(out, b)
}

func (d *datagramDecoder) source(seq uint32, b []byte, now time.Time) (bool, [][]byte) {
	n := nearest(uint64(seq), d.next-1, 24)
	if n >= d.next {
		d.skipTo(n, now)
		d.keep(d.advance(now), b)
		return true, nil
	}
	x := d.get(n)
	if x == nil {
		return true, nil
	}
	if len(x.body) != 0 {
		return false, nil
	}
	since := d.fill(n, b)
	if since.IsZero() {
		return true, nil
	}
	d.late = max(d.late, now.Sub(since))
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
	// A gap in the covered interval may fall between sampled sources.
	var row [maxFECGroup]byte
	selected := chooseSources(last, code, row[:])
	width := len(b) - symbolLengthSize
	var missing [maxGaps]byte
	var count int
	col := len(d.gaps) - 1
	for j, scale := range selected.scales {
		id := n - selected.back(j)
		x := d.get(id)
		switch {
		case x == nil || len(x.body) == 0 && id < d.low:
			return nil
		case len(x.body) == 0:
			// Samples run newest first, so visit each gap at most once.
			for col > i && d.gaps[col].number > id {
				col--
			}
			if d.gaps[col].number != id {
				return nil
			}
			missing[col] = scale
			count++
		default:
			width = max(width, len(x.body))
		}
	}
	if count == 0 {
		return nil
	}
	// Keep the coefficients after the padded symbol. An isolated gap
	// needs only its own coefficient and never enters the row set.
	cols := len(d.gaps)
	if count == 1 && len(d.rows) == 0 {
		cols = 0
	}
	size := symbolLengthSize + sourceCapacity(width)
	buf := make([]byte, size+cols)
	symbol := buf[: symbolLengthSize+width : size]
	copy(symbol, b)
	d.combine(symbol, n, selected)
	if cols == 0 {
		f := fecTables()
		f.scale(&d.parity, symbol, f.inverse[missing[col]], &d.scratch)
		return d.appendRecovered(nil, d.gaps[col].number, symbol)
	}
	copy(buf[size:], missing[:cols])
	d.insert(&datagramRow{unknown: buf[size:], symbol: symbol})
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
