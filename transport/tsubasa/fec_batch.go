package tsubasa

import (
	"crypto/subtle"
	"sync"

	"github.com/metacubex/mihomo/common/once"

	"github.com/klauspost/reedsolomon"
)

const (
	// Start a batch every four repairs, even after a gap. Only the first
	// batch can span two groups, to bound the number of cached matrices.
	repairBatchStep  = 4
	repairBatchSize  = 2 * repairBatchStep
	repairBatchLimit = 16

	// A custom GF(256) matrix must fit both the inputs and the outputs
	// in 256 shards. EncodeIdx handles the last few inputs of a full stripe.
	repairBlockSize = gfSize - repairBatchStep
	repairBlocks    = 2 * maxStripeSize / (gfSize - repairBatchSize)
	minBatchColumns = maxStripeSize / 2
	repairAlignment = 2 * fecBlockSize
	shortRepairTail = 4 // common differences in header and half-packet lengths
	maxRepairTail   = fecBlockSize / 2
	minBatchBytes   = 256 // smaller shards rarely repay the matrix setup
)

// Consecutive stream repairs have the same coefficients in every stripe.
// Only keep matrices for the first few batches. Other seeds use EncodeIdx.
var repairRows = once.OnceValue(func() *[repairBatchLimit][2 * maxStripeSize]byte {
	rows := new([repairBatchLimit][2 * maxStripeSize]byte)
	for i := range rows {
		coefficients(repairSeed(0, i), rows[i][:], false)
	}
	return rows
})

type repairMatrix struct {
	once    sync.Once
	encoder reedsolomon.Encoder
	sum     [repairBatchSize]byte // XOR of the coefficients in each row
}

// Indexed by group of four seeds, number of outputs and input block.
// A peer cannot cause arbitrary matrices to be cached.
var repairMatrices [repairBatchLimit / repairBatchStep][repairBatchSize - 1][repairBlocks]repairMatrix

func matrixForBlock(first, offset, block, count int) *repairMatrix {
	m := &repairMatrices[first/repairBatchStep][count-2][offset/block]
	m.once.Do(func() {
		rows := make([][]byte, count)
		for j := range rows {
			rows[j] = repairRows()[first+j][offset : offset+block]
			for _, c := range rows[j] {
				m.sum[j] ^= c
			}
		}
		m.encoder = newFECEncoder(rows)
	})
	return m
}

func (m *repairMatrix) encode(shards [][]byte) {
	// A long scalar tail costs more than a second Encode. Encode overwrites
	// parity, so the last two blocks can safely overlap the aligned prefix.
	n := len(shards[0])
	if n%fecBlockSize >= fecBlockSize/2 {
		for i, p := range shards {
			shards[i] = p[:n&^(repairAlignment-1)]
		}
		if err := m.encoder.Encode(shards); err != nil {
			panic(err)
		}
		for i, p := range shards {
			shards[i] = p[n-repairAlignment : n]
		}
	}
	if err := m.encoder.Encode(shards); err != nil {
		panic(err)
	}
}

// A single scratch area per direction suffices for all stripes.
type stripeFEC struct {
	inputs  [][]byte
	shards  [][]byte
	partial []byte
	parity  fecParity
}

// The receiver needs slots for missing trailing packets, too. Keep the
// slice headers between repairs and release all references to packet data.
func (w *stripeFEC) symbols(packets [][]byte, count int, whole bool) [][]byte {
	if !whole {
		count *= 2
	}
	if len(w.inputs) < count {
		w.inputs = make([][]byte, count)
	}
	dst := w.inputs[:count]
	if whole {
		copy(dst, packets)
	} else {
		for i, p := range packets {
			mid := (len(p) + 1) / 2
			dst[2*i], dst[2*i+1] = p[:mid], p[mid:]
		}
	}
	return dst
}

func clearSymbols(src [][]byte) {
	for i := range src {
		src[i] = nil
	}
}

// Use the same coefficient rows as a batch, even when only one repair
// is due. The caller supplies a zeroed symbol in the send buffer.
func (w *stripeFEC) encodeSingle(out []byte, src [][]byte, index int) {
	var row []byte
	if index < repairBatchLimit {
		row = repairRows()[index][:len(src)]
	} else {
		var coeff [2 * maxStripeSize]byte
		row = coefficients(repairSeed(0, index), coeff[:len(src)], false)
	}
	fecTables().accumulate(&w.parity, out, src, row, &w.partial)
}

// Pick the common prefix of the full packets or their two halves, and
// the possibly larger input span that Encode can read from each buffer.
func batchPrefix(src [][]byte, width, count int) (size, span int) {
	if len(src) < minBatchColumns || len(src) > 2*maxStripeSize || width < minBatchBytes {
		return 0, 0
	}
	// Keep the long prefix when only a few packets are short. Try a
	// wider range of lengths if it lets a mixed stripe use the matrix.
	capacity := maxPacketSize
	for _, tail := range [...]int{shortRepairTail, maxRepairTail} {
		size = width
		full := 0
		for _, p := range src {
			if len(p) >= width-tail {
				size = min(size, len(p))
				capacity = min(capacity, cap(p))
				full++
			}
		}
		if full*4 >= len(src)*3 {
			break
		}
		if tail == maxRepairTail {
			return 0, 0
		}
	}
	// Stripe buffers are retained under the session lock. Encode works
	// byte by byte, so bytes beyond size can be read without zeroing
	// them as long as we discard the corresponding output.
	// The AVX2 loops in reedsolomon's Encode process 32 bytes at a time
	// for four or more outputs and 64 bytes for two or three outputs.
	alignment := repairAlignment
	if count >= 4 {
		alignment = fecBlockSize
	}
	span = (size + alignment - 1) &^ (alignment - 1)
	if span <= capacity {
		return size, span
	}
	return size, size
}

func batchCapacity(first int) int {
	if first == 0 {
		return repairBatchSize
	}
	return repairBatchStep
}

func matchingRepairs(rs []repair) (int, int) {
	if len(rs) < 2 {
		return 0, 0
	}
	for start := 0; start < repairBatchLimit; start += repairBatchStep {
		if rs[0].seed != repairSeed(0, start) {
			continue
		}
		count := 1
		for count < min(len(rs), batchCapacity(start)) && rs[count].seed == repairSeed(0, start+count) {
			count++
		}
		return start, count
	}
	return 0, 0
}

// encodeBatch forms consecutive repair symbols. On receive, reserve space for
// the missing coefficients before each symbol so it can be solved in place.
func (w *stripeFEC) encodeBatch(buf []byte, src [][]byte, first, count, width, missing int) []byte {
	block := min(repairBlockSize, gfSize-count)
	cols := len(src) / block * block
	// For a substantial last block, EncodeIdx can update all outputs
	// together. Stay with single-output calls for oversized shards where
	// the library may split the work and allocate per column.
	if width-symbolLengthSize <= DefaultMTU && len(src)-cols >= minBatchColumns {
		cols = len(src)
	}
	if cols == 0 {
		return nil
	}
	size, span := batchPrefix(src, width-symbolLengthSize, count)
	if size == 0 {
		return nil
	}
	stride := missing + width
	buf = extendSymbol(buf[:0], count*stride)
	var rows [repairBatchSize][]byte
	dst := rows[:count]
	for i := range dst {
		dst[i] = buf[i*stride+missing : (i+1)*stride]
	}

	f := fecTables()
	coeff := repairRows()
	w.encodeBlocks(src[:cols], dst, first, block, size, span)
	// The matrix accounts for size bytes in every column. Correct short
	// or missing inputs individually and group longer ones by tail length
	// so each length correction is multiplied only once per row.
	var sums [maxRepairTail][repairBatchSize]byte
	for i, p := range src[:cols] {
		if len(p) == size {
			continue
		}
		if len(p) < size {
			for j, d := range dst {
				c := coeff[first+j][i]
				f.addLength(d, size^len(p), c)
				f.addScaled(&w.parity, d[symbolLengthSize:], p, c)
			}
			continue
		}
		tail := p[size:]
		sum := &sums[len(tail)-1]
		for j, d := range dst {
			c := coeff[first+j][i]
			sum[j] ^= c
			f.addShort(d[symbolLengthSize+size:], tail, c)
		}
	}
	for j, d := range dst {
		for k := range sums[:width-symbolLengthSize-size] {
			if c := sums[k][j]; c != 0 {
				f.addLength(d, size^(size+k+1), c)
			}
		}
		for i, p := range src[cols:] {
			f.addSymbol(&w.parity, d, p, coeff[first+j][cols+i])
		}
	}
	return buf
}

// A short or missing input contributes zero to the matrix. Each call
// to Encode overwrites parity, so combine its valid prefix with XOR.
func (w *stripeFEC) encodeBlocks(src, dst [][]byte, first, block, size, span int) {
	// Only Encode needs a full set of input headers and a zero shard.
	// A partial block passes one input at a time to EncodeIdx.
	inputs, zeroSize := 0, 0
	if len(src) >= block {
		inputs, zeroSize = block, span
	}
	if len(w.shards) < inputs+len(dst) {
		w.shards = make([][]byte, min(gfSize, inputs+repairBatchSize))
	}
	shards := w.shards[:inputs+len(dst)]
	parity := shards[inputs:]
	space := zeroSize
	if span != size || len(src) > block {
		space += len(dst) * span
	}
	if cap(w.partial) < space {
		w.partial = make([]byte, space)
	}
	w.partial = w.partial[:space]
	zero, tmp := w.partial[:zeroSize], w.partial[zeroSize:]
	for i := range zero {
		zero[i] = 0
	}
	f := fecTables()
	for off := 0; off < len(src); off += block {
		end := min(off+block, len(src))
		direct := off == 0 && size == span
		for i, d := range dst {
			if direct {
				parity[i] = d[symbolLengthSize:][:size]
			} else {
				parity[i] = tmp[i*span : (i+1)*span]
			}
		}
		matrix := matrixForBlock(first, off, block, len(dst))
		if end == off+block {
			for i, p := range src[off:end] {
				if len(p) < size {
					p = zero
				}
				shards[i] = p[:span]
			}
			matrix.encode(shards)
		} else {
			// EncodeIdx accumulates into parity. Direct outputs start
			// at zero, but scratch can still contain the previous block.
			for i := range tmp {
				tmp[i] = 0
			}
			for i, p := range src[off:end] {
				if len(p) < size {
					continue
				}
				if err := matrix.encoder.EncodeIdx(p[:span], i, parity); err != nil {
					panic(err)
				}
			}
		}
		for i, d := range dst {
			// Remove the coefficients of unused trailing columns.
			sum := matrix.sum[i]
			if end < off+block {
				for _, c := range repairRows()[first+i][end : off+block] {
					sum ^= c
				}
			}
			f.addLength(d, size, sum)
			if !direct {
				body := d[symbolLengthSize:][:size]
				subtle.XORBytes(body, body, tmp[i*span:][:size])
			}
		}
	}
	clearSymbols(shards)
}
