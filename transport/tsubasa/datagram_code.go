package tsubasa

import "time"

// Rolling UDP protection (CapAlong). A SOURCE carries a 24-bit packet
// number. A REPAIR names the low 16 bits of its last source, a selection
// pattern and one coded symbol. Both ends expand the same pattern.
const (
	frameNack        = 0x0d
	frameSource      = 0x17
	frameRepair      = 0x18
	sourceHeaderSize = 1 + 3 // type, sequence
	repairFieldsSize = 2 + 2 // last source, pattern
	repairHeaderSize = 1 + repairFieldsSize
	maxSources       = 4096
	maxGaps          = 512
	sourceLifetime   = 400 * time.Millisecond
)

type slidingFEC struct {
	paths   [maxPaths]*datagramLoss
	encoder datagramEncoder
	decoder datagramDecoder
}

type codedSource struct {
	at   time.Time
	body []byte // original length, zero-padded through sourceCapacity
}

// Allow one shorter packet between full ones. Shrink the slot if it
// was already oversized on the last pass, or held a jumbo packet.
func (x *codedSource) keep(b []byte) []byte {
	size, room := sourceCapacity(len(b)), cap(x.body)
	shrink := room > size && (room > sourceCapacity(DefaultMTU) || room > sourceCapacity(len(x.body)))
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

// The sender and receiver retain numbered slots for the same amount of
// time. An empty body marks a gap, even if the slot still has storage.
type sourceWindow struct {
	first, next uint64
	slots       []codedSource // starts at 64 and doubles, always a power of two
	parity      fecParity
}

func (w *sourceWindow) get(n uint64) *codedSource {
	if n < w.first || n >= w.next {
		return nil
	}
	return w.slot(n)
}

// slot is for packet numbers already known to be in the window.
func (w *sourceWindow) slot(n uint64) *codedSource {
	return &w.slots[n&uint64(len(w.slots)-1)]
}

// The caller replaces the old body or marks a gap by clearing its length.
func (w *sourceWindow) advance(now time.Time) *codedSource {
	n := w.next
	if len(w.slots) == 0 {
		w.first, w.slots = n, make([]codedSource, 64)
	} else if n-w.first == uint64(len(w.slots)) {
		if len(w.slots) < maxSources && now.Sub(w.get(w.first).at) < sourceLifetime {
			slots := make([]codedSource, len(w.slots)*2)
			for i := w.first; i < n; i++ {
				slots[i&uint64(len(slots)-1)] = *w.get(i)
			}
			w.slots = slots
		} else {
			w.first++
		}
	}
	w.next++
	x := w.slot(n)
	x.at = now
	return x
}

// push takes ownership of body, including any room for padding.
func (w *sourceWindow) push(body []byte, now time.Time) uint64 {
	n := w.next
	x := w.advance(now)
	size := sourceCapacity(len(body))
	x.body = extendSymbol(body, size)[:len(body):size]
	return n
}

func (w *sourceWindow) countAfter(at time.Time, start *uint64) int {
	i := max(w.first, *start)
	for i < w.next && !w.get(i).at.After(at) {
		i++
	}
	*start = i
	return int(w.next - i)
}

func (w *sourceWindow) clear() {
	w.first, w.slots = w.next, nil
}

// A repair pattern packs the source count, sampling stride and seed into 16 bits.
const (
	seedBits       = 7
	strideBits     = 3
	countShift     = seedBits + strideBits
	countBits      = 16 - countShift
	strideStep     = 1 << seedBits
	seedMask       = strideStep - 1
	maxStrideShift = 1<<strideBits - 1
	countStep      = 1 << countShift
	maxCountCode   = (1<<countBits - 1) << countShift
	recentSources  = 32
)

// The high six bits encode an integer length, exactly up to 16 and
// thereafter with three mantissa bits.
func sourceCount(code uint16) int {
	n := int(code >> countShift)
	if n < 16 {
		return n
	}
	return (8 + n%8) << (n/8 - 1)
}

func sourcePattern(count, available int, share, budget float64) uint16 {
	code := uint16(countStep)
	for code < maxCountCode && sourceCount(code) < count && sourceCount(code+countStep) <= available {
		code += countStep
	}
	cost := share * float64(sourceCount(code)-recentSources)
	for step := 0; step < maxStrideShift && cost > budget; step++ {
		code += strideStep
		cost /= 2
	}
	return code
}

// Keep the draws alongside the coefficients so we can check the selected
// packets before allocating a symbol or multiplying any of their data.
type sourceSelection struct {
	scales, draws []byte
	shift         uint16
}

func chooseSources(last, code uint16, row []byte) sourceSelection {
	shift := (code >> seedBits) & maxStrideShift
	span := sourceCount(code)
	recent := min(recentSources, span)
	if shift == 0 {
		// Every group has one member. No random draws are needed to select it.
		recent = span
	}
	groups := (span - recent) >> shift
	// Each extra draw selects from at least two sources, so the
	// coefficients and draws together fit in span bytes.
	c := coefficients(repairSeed(uint32(last), int(code)), row[:recent+2*groups], false)
	return sourceSelection{c[:recent+groups], c[recent+groups:], shift}
}

// Always cover the newest sources. For older packets each draw selects
// one random source per group of 2^shift packets.
func (s sourceSelection) back(i int) uint64 {
	if i < recentSources || s.shift == 0 {
		return uint64(i)
	}
	group := i - recentSources
	return uint64(recentSources + (group << s.shift) + int(s.draws[group]>>(8-s.shift)))
}

// The caller has checked the window and reserved space for the widest
// selected source. Each EncodeIdx only needs this source's padded prefix.
func (w *sourceWindow) combine(dst []byte, last uint64, selected sourceSelection) {
	f := fecTables()
	p := &w.parity
	body := dst[symbolLengthSize:]
	var sum byte
	p[0] = body
	for i, scale := range selected.scales {
		src := w.slot(last - selected.back(i)).body
		if len(src) == 0 {
			continue
		}
		if len(src) == len(body) {
			sum ^= scale
		} else {
			f.addLength(dst, len(src), scale)
		}
		src = src[:sourceCapacity(len(src))]
		p[0] = p[0][:len(src)]
		if len(src) < fecBlockSize {
			f.addShort(p[0], src, scale)
		} else {
			f.addColumn(p, src, scale)
		}
	}
	p[0] = nil
	f.addLength(dst, len(body), sum)
}

func extendSymbol(b []byte, size int) []byte {
	if size > len(b) {
		b = append(b, make([]byte, size-len(b))...)
	}
	return b
}
