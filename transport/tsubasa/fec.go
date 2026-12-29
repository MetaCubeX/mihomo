package tsubasa

import (
	"encoding/binary"

	"github.com/metacubex/mihomo/common/once"
)

const gfSize = 1 << 8

// The v2 handshake and stream stripes use the same systematic erasure code.
// Each symbol includes its original length, followed by implicit zero padding.
// The multiplication table is for the public GF(256) code (polynomial 0x11d).
var fecTables = once.OnceValues(func() (*[gfSize][gfSize]byte, *[gfSize]byte) {
	product := new([gfSize][gfSize]byte)
	reciprocal := new([gfSize]byte)
	for a := 1; a < gfSize; a++ {
		v := a
		for bit := 1; bit < gfSize; bit <<= 1 {
			for b := 0; b < bit; b++ {
				product[a][bit+b] = product[a][b] ^ byte(v)
				if product[a][bit+b] == 1 {
					reciprocal[a] = byte(bit + b)
				}
			}
			v <<= 1
			if v >= gfSize {
				v ^= 0x11d
			}
		}
	}
	return product, reciprocal
})

func addScaled(dst, src []byte, mul *[gfSize]byte) {
	for i, v := range src {
		dst[i] ^= mul[v]
	}
}

// Section 5.11 defines the short repair number. Handshake pieces and
// stream stripes use generation zero.
func repairSeed(generation uint32, index int) uint32 {
	v := uint64(generation)<<32 | uint64(index)
	v = (v ^ (v >> 33)) * 0xff51afd7ed558ccd
	v = (v ^ (v >> 33)) * 0xc4ceb9fe1a85ec53
	return uint32(v ^ (v >> 33))
}

func coefficients(seed uint32, count int, legacy bool) []byte {
	row := make([]byte, count)
	const step = 0x9e3779b97f4a7c15
	state := uint64(seed) * step
	if legacy {
		state = uint64(seed)*2 + 1
	}
	var word uint64
	for i := range row {
		if legacy {
			state ^= state << 13
			state ^= state >> 7
			state ^= state << 17
			word = state
		} else if i%8 == 0 {
			state += step
			word = (state ^ (state >> 30)) * 0xbf58476d1ce4e5b9
			word = (word ^ (word >> 27)) * 0x94d049bb133111eb
			word ^= word >> 31
		}
		row[i] = byte(word)
		if row[i] == 0 {
			row[i] = 1
		}
		word >>= 8
	}
	return row
}

// A repair symbol includes the original packet length as a uint16.
const symbolLengthSize = 2

type repair struct {
	seed uint32
	data []byte
}

func addSymbol(dst, src []byte, mul *[gfSize]byte) {
	dst[0] ^= mul[byte(len(src)>>8)]
	dst[1] ^= mul[byte(len(src))]
	addScaled(dst[symbolLengthSize:], src, mul)
}

func encodeRepair(packets [][]byte, seed uint32, legacy bool) []byte {
	width := 0
	for _, p := range packets {
		if len(p) > width {
			width = len(p)
		}
	}
	out := make([]byte, width+symbolLengthSize)
	product, _ := fecTables()
	for i, c := range coefficients(seed, len(packets), legacy) {
		addSymbol(out, packets[i], &product[c])
	}
	return out
}

// recoverSymbols eliminates known columns before solving for the erasures.
// A dependent row is harmless. Only commit the result when all lengths fit.
func recoverSymbols(src [][]byte, repairs []repair, legacy bool) bool {
	missing := make([]int, 0, len(repairs))
	for i, p := range src {
		if p == nil {
			missing = append(missing, i)
		}
	}
	n := len(missing)
	if n == 0 {
		return true
	}
	if len(repairs) < n {
		return false
	}
	basis := make([][]byte, n)
	width := len(repairs[0].data)
	if width < symbolLengthSize {
		return false
	}
	product, reciprocal := fecTables()
	rank := 0
	for _, r := range repairs {
		if len(r.data) != width {
			return false
		}
		row := make([]byte, n+width)
		copy(row[n:], r.data)
		cs := coefficients(r.seed, len(src), legacy)
		for i, p := range src {
			if len(p)+symbolLengthSize > width {
				return false
			}
			if p != nil {
				addSymbol(row[n:], p, &product[cs[i]])
			}
		}
		for i, pos := range missing {
			row[i] = cs[pos]
		}
		for i, v := range row[:n] {
			if v == 0 {
				continue
			}
			if basis[i] != nil {
				addScaled(row[i:], basis[i][i:], &product[v])
				continue
			}
			mul := &product[reciprocal[v]]
			for j := i; j < len(row); j++ {
				row[j] = mul[row[j]]
			}
			basis[i] = row
			rank++
			break
		}
		if rank == n {
			break
		}
	}
	if rank != n {
		return false
	}
	for i := n - 1; i >= 0; i-- {
		for j := 0; j < i; j++ {
			if c := basis[j][i]; c != 0 {
				addScaled(basis[j][n:], basis[i][n:], &product[c])
			}
		}
		if int(binary.BigEndian.Uint16(basis[i][n:])) > width-symbolLengthSize {
			return false
		}
	}
	for i, pos := range missing {
		body := basis[i][n:]
		size := int(binary.BigEndian.Uint16(body))
		body = body[symbolLengthSize:]
		src[pos] = body[:size:size]
	}
	return true
}

func splitSymbols(data []byte, n int) [][]byte {
	size := (len(data) + n - 1) / n
	buf := make([]byte, n*size)
	copy(buf, data)
	out := make([][]byte, n)
	for i := range out {
		out[i] = buf[i*size : (i+1)*size : (i+1)*size]
	}
	return out
}
