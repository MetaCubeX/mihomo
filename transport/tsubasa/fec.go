package tsubasa

import (
	"crypto/subtle"
	"encoding/binary"
)

// Section 5.11 defines the short repair number. Handshake pieces and
// stream stripes use generation zero.
func repairSeed(generation uint32, index int) uint32 {
	v := uint64(generation)<<32 | uint64(index)
	v = (v ^ (v >> 33)) * 0xff51afd7ed558ccd
	v = (v ^ (v >> 33)) * 0xc4ceb9fe1a85ec53
	return uint32(v ^ (v >> 33))
}

func coefficients(seed uint32, row []byte, legacy bool) []byte {
	if legacy {
		state := uint64(seed)*2 + 1
		for i := range row {
			state ^= state << 13
			state ^= state >> 7
			state ^= state << 17
			row[i] = byte(state)
			if row[i] == 0 {
				row[i] = 1
			}
		}
		return row
	}

	// SplitMix64 supplies eight coefficients in little-endian order.
	const step = 0x9e3779b97f4a7c15
	const ones = ^uint64(0) / 0xff
	state := uint64(seed) * step
	for p := row; len(p) != 0; {
		state += step
		word := (state ^ (state >> 30)) * 0xbf58476d1ce4e5b9
		word = (word ^ (word >> 27)) * 0x94d049bb133111eb
		word ^= word >> 31
		// Set zero bytes to one. A borrow can also flag a byte equal
		// to one, in which case setting its low bit is harmless.
		word |= ((word - ones) &^ word & (ones << 7)) >> 7
		if len(p) < 8 {
			var tail [8]byte
			binary.LittleEndian.PutUint64(tail[:], word)
			copy(p, tail[:])
			break
		}
		binary.LittleEndian.PutUint64(p, word)
		p = p[8:]
	}
	return row
}

// The v2 handshake and stream stripes use the same systematic erasure code.
// Each symbol includes its original length as a uint16, followed by the data
// and implicit zero padding.
const symbolLengthSize = 2

type repair struct {
	seed uint32
	data []byte
}

func encodeRepair(packets [][]byte, seed uint32, legacy bool) []byte {
	width := 0
	for _, p := range packets {
		if len(p) > width {
			width = len(p)
		}
	}
	out := make([]byte, width+symbolLengthSize)
	var parity fecParity
	var row [maxFECGroup]byte
	fecTables().accumulate(&parity, out, packets, coefficients(seed, row[:len(packets)], legacy), nil)
	return out
}

// A repair starts with zeroes on send and the received symbol on recovery.
// Keep the length out of the EncodeIdx workspace so the payload can
// start at the beginning of the scratch buffer.
func (f *fecCode) accumulate(p *fecParity, out []byte, packets [][]byte, row []byte, scratch *[]byte) {
	body := out[symbolLengthSize:]
	width := len(body)
	useScratch := scratch != nil && width >= minBatchBytes && width%fecBlockSize != 0
	if useScratch {
		// Keep tiny tails as-is. Rounding them up costs nearly a full
		// block per column when EncodeIdx uses its scalar implementation.
		span := width
		if width%fecBlockSize > shortRepairTail {
			span = sourceCapacity(width)
		}
		*scratch = extendSymbol((*scratch)[:0], span)
		body = *scratch
	}

	// Each retained column can use the aligned workspace independently.
	// Bytes past width are discarded, even if the input padding is nonzero.
	var sum byte
	row = row[:len(packets)]
	p[0] = body
	for i, src := range packets {
		c := row[i]
		if len(src) == width && width >= fecBlockSize {
			sum ^= c
			if cap(src) >= len(body) {
				src = src[:len(body)]
			}
			p[0] = p[0][:len(src)]
			f.addColumn(p, src, c)
		} else if len(src) > 0 {
			f.addLength(out, len(src), c)
			if scratch != nil && width >= minBatchBytes && width-len(src) <= shortRepairTail && cap(src) >= len(body) {
				// Unequal halves can still use full blocks. Cancel the
				// extra bytes that fall inside the transmitted symbol.
				p[0] = body
				f.addColumn(p, src[:len(body)], c)
				f.addShort(body[len(src):width], src[len(src):width], c)
			} else {
				f.addScaled(p, body, src, c)
				p[0] = body
			}
		}
	}
	p[0] = nil
	f.addLength(out, width, sum)
	if useScratch {
		dst := out[symbolLengthSize:]
		subtle.XORBytes(dst, dst, body)
	}
}

// Handshake pieces and legacy datagram groups need no stripe workspace.
func recoverSymbols(src [][]byte, repairs []repair, legacy bool) bool {
	return solveSymbols(src, repairs, legacy, nil)
}

// Eliminate known columns before solving for the erasures. A dependent
// row is harmless. Only commit the result when all lengths fit.
func solveSymbols(src [][]byte, repairs []repair, legacy bool, work *stripeFEC) bool {
	// Most stripes lose only a few symbols. Keep the indices and
	// pivot slice headers on the stack for those repairs.
	const smallSolve = 32
	missing := make([]int, 0, smallSolve)
	if len(repairs) > cap(missing) {
		missing = make([]int, 0, min(len(src), len(repairs)))
	}
	longest := 0
	for i, p := range src {
		if p == nil {
			if len(missing) == len(repairs) {
				return false
			}
			missing = append(missing, i)
		}
		longest = max(longest, len(p))
	}
	n := len(missing)
	if n == 0 {
		return true
	}
	width := len(repairs[0].data)
	if width < longest+symbolLengthSize {
		return false
	}
	var parity *fecParity
	var scratch *[]byte
	if work != nil {
		parity = &work.parity
		scratch = &work.partial
	} else {
		parity = new(fecParity)
	}
	basis := make([][]byte, smallSolve)
	if n > len(basis) {
		basis = make([][]byte, n)
	}
	var coeff [maxFECGroup]byte
	f := fecTables()
	rank := 0
	var ready []byte
	var first int
	for j, r := range repairs {
		if len(r.data) != width || n-rank > len(repairs)-j {
			return false
		}
		// Compute the known columns together, leaving elimination in the
		// original arrival order even if a row turns out to be dependent.
		if work != nil && !legacy && len(src) >= minBatchColumns && len(ready) == 0 {
			if start, count := matchingRepairs(repairs[j : j+n-rank]); count >= 2 {
				first = start
				ready = work.encodeBatch(nil, src, start, count, width, n)
			}
		}
		var row, cs []byte
		if len(ready) > 0 {
			row, ready = ready[:n+width], ready[n+width:]
			cs = repairRows()[first][:len(src)]
			first++
			subtle.XORBytes(row[n:], row[n:], r.data)
		} else {
			row = make([]byte, n+width)
			cs = coefficients(r.seed, coeff[:len(src)], legacy)
			copy(row[n:], r.data)
			f.accumulate(parity, row[n:], src, cs, scratch)
		}
		for i, pos := range missing {
			row[i] = cs[pos]
		}
		for i, v := range row[:n] {
			if v == 0 {
				continue
			}
			if basis[i] != nil {
				f.addScaled(parity, row[i:], basis[i][i:], v)
				continue
			}
			f.scale(parity, row[i:], f.inverse[v], scratch)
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
				f.addScaled(parity, basis[j][n:], basis[i][n:], c)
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
