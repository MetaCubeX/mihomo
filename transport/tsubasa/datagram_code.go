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
	body []byte // original length, zero-padded through cap
}

// A window entry can contribute to many repairs. Pad once so EncodeIdx
// can process full blocks without extending the symbol on the wire.
func sourceCapacity(n int) int {
	if n < fecBlockSize {
		return n
	}
	return (n + fecBlockSize - 1) &^ (fecBlockSize - 1)
}

func cloneSource(b []byte) []byte {
	p := make([]byte, len(b), sourceCapacity(len(b)))
	copy(p, b)
	return p
}

// A window can contain sources wider than the current symbol. Finish the
// old length contribution before growing the backing buffer and rebinding it.
func (s *symbolSum) addSource(b []byte, header int, x *codedSource, scale byte) []byte {
	if len(x.body) > s.width {
		s.finish()
		b = extendSymbol(b, header+symbolLengthSize+cap(x.body))
		*s = s.code.startSum(s.parity, b[header:], len(x.body))
	}
	s.add(x.body[:cap(x.body)], len(x.body), scale)
	return b
}

// The sender and receiver retain numbered slots for the same amount of
// time. On the receive side a nil body is a packet still missing.
type sourceWindow struct {
	first, next uint64
	slots       []codedSource
}

func (w *sourceWindow) get(n uint64) *codedSource {
	if n < w.first || n >= w.next {
		return nil
	}
	return &w.slots[n%uint64(len(w.slots))]
}

// push takes ownership of body, including any room for padding.
func (w *sourceWindow) push(body []byte, now time.Time) uint64 {
	n := w.next
	if len(w.slots) == 0 {
		w.first, w.slots = n, make([]codedSource, 64)
	} else if n-w.first == uint64(len(w.slots)) {
		if len(w.slots) < maxSources && now.Sub(w.get(w.first).at) < sourceLifetime {
			slots := make([]codedSource, len(w.slots)*2)
			for i := w.first; i < n; i++ {
				slots[i%uint64(len(slots))] = *w.get(i)
			}
			w.slots = slots
		} else {
			w.first++
		}
	}
	w.next++
	size := sourceCapacity(len(body))
	body = extendSymbol(body, size)[:len(body):size]
	*w.get(n) = codedSource{now, body}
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

// Always cover the newest sources. For older packets the middle
// three bits select one random source per group of 2^shift packets.
func selectSources(last, code uint16, visit func(back uint64, scale byte)) {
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
	var row [maxFECGroup]byte
	c := coefficients(repairSeed(uint32(last), int(code)), row[:recent+2*groups], false)
	for i, x := range c[:recent] {
		visit(uint64(i), x)
	}
	for i, draw := range c[recent+groups:] {
		back := recent + (i << shift) + int(draw>>(8-shift))
		visit(uint64(back), c[recent+i])
	}
}

func extendSymbol(b []byte, size int) []byte {
	if size > len(b) {
		b = append(b, make([]byte, size-len(b))...)
	}
	return b
}
