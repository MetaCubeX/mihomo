package sudoku

import (
	"encoding/binary"
	"math/bits"
)

// A Layout is how the packed and datagram codecs put symbols on the wire,
// four to a 5-byte group.
//
// Dense sends each symbol as it is, the ten bits of its five hints, and
// reads the group as a little-endian 40-bit integer: its bytes look
// random.
//
// LowEntropy sends instead each symbol's rank, the place of its five hints
// among the 288 hint tuples of the template's grids, in ascending order.
// The template being universal, the rank tells the grid as the hints do.
// A group's four ranks make a number below 288⁴, which is below 93⁵: in
// base 93, most significant digit first, each digit d sent as Alphabet[d],
// they fill the same five bytes. The bytes then come from Alphabet alone,
// with about three bits set and two in three printable ASCII, like those of
// the original Sudoku's prefer_entropy layout. Only the 32 spare grids pad
// a LowEntropy stream: the 736 hint tuples of no grid have no rank.
type Layout uint8

const (
	Dense Layout = iota
	LowEntropy
)

// Alphabet holds, in ascending order, the 93 bytes of the LowEntropy
// layout: the hint bytes (0vv0pppp) and padding bytes (0x10..0x17,
// 0x80..0x87) of the original Sudoku's entropy layout, and 0x30..0x3C.
var Alphabet [93]byte

var (
	digit [256]uint8      // byte -> index in Alphabet, or 0xFF
	pairs [93 * 93]uint16 // two digits, high first -> their bytes, little-endian
)

func init() {
	n := 0
	for b := range digit {
		digit[b] = 0xFF
		if b&0x90 == 0 || b&0xF8 == 0x10 || b&0xF8 == 0x80 || 0x30 <= b && b <= 0x3C {
			Alphabet[n], digit[b] = byte(b), uint8(n)
			n++
		}
	}
	for i := range pairs {
		pairs[i] = uint16(Alphabet[i/93]) | uint16(Alphabet[i%93])<<8
	}
}

// Rank tables, filled with the symbol tables of packed.go.
var (
	rankOf [32][288]uint16  // grid index -> rank
	ranked [32][1024]uint16 // rank -> grid index, or 288 past the ranks
)

// symbols returns template t's table of grid index -> symbol.
func (l Layout) symbols(t int) *[288]uint16 {
	if l == Dense {
		return &projected[t]
	}
	return &rankOf[t]
}

// grids returns template t's table of symbol -> grid index, or 288.
func (l Layout) grids(t int) *[1024]uint16 {
	if l == Dense {
		return &gridOf[t]
	}
	return &ranked[t]
}

// nonGrid returns template t's padding symbols other than the spare
// grids'.
func (l Layout) nonGrid(t int) []uint16 {
	if l == Dense {
		return nonGrid[t][:]
	}
	return nil
}

// encode writes the whole groups of p at buf, each byte b as symbol
// sym[b], and returns the bytes written; buf needs 3 spare bytes.
//
// Each layout has a loop of its own: in a loop shared with LowEntropy,
// base93 slows the Dense layout by a quarter.
func (l Layout) encode(buf, p []byte, sym *[256]uint16) int {
	w := 0
	if l == Dense {
		for ; len(p) >= 4; p = p[4:] {
			binary.LittleEndian.PutUint64(buf[w:], group(sym, p))
			w += 5
		}
	} else {
		for ; len(p) >= 4; p = p[4:] {
			binary.LittleEndian.PutUint64(buf[w:], base93(group(sym, p)))
			w += 5
		}
	}
	return w
}

// group returns the symbols of p's first four bytes as a group.
func group(sym *[256]uint16, p []byte) uint64 {
	p = p[:4]
	return uint64(sym[p[0]]) | uint64(sym[p[1]])<<10 | uint64(sym[p[2]])<<20 | uint64(sym[p[3]])<<30
}

// groupVia is group with each byte b as symbol sym[grid[b]].
func groupVia(grid, sym *[288]uint16, p []byte) uint64 {
	p = p[:4]
	return uint64(sym[grid[p[0]]]) | uint64(sym[grid[p[1]]])<<10 |
		uint64(sym[grid[p[2]]])<<20 | uint64(sym[grid[p[3]]])<<30
}

// pack writes sym, four symbols to a group, at buf and returns the bytes
// written; len(sym) must be a multiple of 4, and buf needs 3 spare bytes.
// Each layout has a loop of its own, as in encode.
func (l Layout) pack(buf []byte, sym []uint16) int {
	w := 0
	if l == Dense {
		for ; len(sym) >= 4; sym = sym[4:] {
			binary.LittleEndian.PutUint64(buf[w:], groupOf(sym))
			w += 5
		}
	} else {
		for ; len(sym) >= 4; sym = sym[4:] {
			binary.LittleEndian.PutUint64(buf[w:], base93(groupOf(sym)))
			w += 5
		}
	}
	return w
}

// groupOf returns the first four symbols of sym as a group.
func groupOf(sym []uint16) uint64 {
	sym = sym[:4]
	return uint64(sym[0]) | uint64(sym[1])<<10 | uint64(sym[2])<<20 | uint64(sym[3])<<30
}

// le40 reads a Dense group.
func le40(b []byte) uint64 {
	return uint64(binary.LittleEndian.Uint32(b)) | uint64(b[4])<<32
}

// The LowEntropy digits come out of a number in fixed point, without
// division: with m = ⌈2⁶⁴ / bᵏ⌉, the 128-bit product v·m holds ⌊v / bᵏ⌋
// in its high word and the fraction (v mod bᵏ) / bᵏ in its low word, and
// each further multiplication of the fraction by b moves the next digit
// into the high word. The product overshoots by less than v < 93⁵ < 2³³,
// and a digit stays exact while the overshoot times bᵏ stays below 2⁶⁴:
// here bᵏ is 93³ or 288³, both below 2²⁵.
const (
	inv93p3  = (1<<64-1)/(93*93*93) + 1    // ⌈2⁶⁴ / 93³⌉
	inv288p3 = (1<<64-1)/(288*288*288) + 1 // ⌈2⁶⁴ / 288³⌉
)

// base93 writes the ranks of g as five base-93 digits, the first two and
// the last two at once through pairs.
func base93(g uint64) uint64 {
	v := ((g&1023)*288+g>>10&1023)*(288*288) + (g>>20&1023)*288 + g>>30
	d01, f := bits.Mul64(v, inv93p3)
	d2, f := bits.Mul64(f, 93)
	d34, _ := bits.Mul64(f, 93*93)
	return uint64(pairs[d01]) | uint64(Alphabet[d2])<<16 | uint64(pairs[d34])<<24
}

// number reads the five base-93 digits of a LowEntropy group as a number,
// along with the union of the digits: a byte off Alphabet sets its top bit.
func number(b []byte) (v uint64, digits uint8) {
	b = b[:5]
	d0, d1, d2, d3, d4 := digit[b[0]], digit[b[1]], digit[b[2]], digit[b[3]], digit[b[4]]
	return (uint64(d0)*93+uint64(d1))*(93*93*93) + uint64((uint32(d2)*93+uint32(d3))*93+uint32(d4)),
		d0 | d1 | d2 | d3 | d4
}

// ranks splits the number of a group into its four ranks, the first sent
// first. The group is one of the layout if every byte is in Alphabet and
// the number is below 288⁴, that is, the first rank below 288. The ranks
// come apart, rather than as a group, so that each can be looked up as
// soon as it is known.
func ranks(v uint64, digits uint8) (r0, r1, r2, r3 uint64, ok bool) {
	r0, f := bits.Mul64(v, inv288p3)
	r1, f = bits.Mul64(f, 288)
	r2, f = bits.Mul64(f, 288)
	r3, _ = bits.Mul64(f, 288)
	return r0, r1, r2, r3, digits < 0x80 && r0 < 288
}
