package tsubasa

import (
	"crypto/subtle"
	"sync"

	"github.com/metacubex/mihomo/common/once"

	"github.com/klauspost/reedsolomon"
)

const (
	// Start a batch every four repairs, but never cross an eight-row
	// boundary. Only the first two sets of eight rows use matrices.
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
	rows    [][]byte
	sum     [repairBatchSize]byte // XOR of the coefficients in each row
}

// Indexed by group of four seeds, number of outputs and input block.
// A peer cannot cause arbitrary matrices to be cached.
var repairMatrices [repairBatchLimit / repairBatchStep][repairBatchSize - 1][repairBlocks]repairMatrix

func matrixForBlock(first, offset, block, count int) *repairMatrix {
	m := &repairMatrices[first/repairBatchStep][count-2][offset/block]
	m.once.Do(func() {
		m.rows = make([][]byte, count)
		for j := range m.rows {
			m.rows[j] = repairRows()[first+j][offset : offset+block]
			for _, c := range m.rows[j] {
				m.sum[j] ^= c
			}
		}
		m.encoder = newFECEncoder(m.rows)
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
	return repairBatchSize - first%repairBatchSize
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
	payload := width - symbolLengthSize
	if len(src) < minBatchColumns || len(src) > 2*maxStripeSize || payload < minBatchBytes {
		return nil
	}
	block := min(repairBlockSize, gfSize-count)
	var rows [repairBatchSize][]byte
	dst := rows[:count]
	cols := 0
	for len(src)-cols >= minBatchColumns {
		end := min(cols+block, len(src))
		part := src[cols:end]
		// Input blocks in the same stripe can have different common lengths.
		size, span := batchPrefix(part, payload, count)
		if payload > DefaultMTU && (len(part) < block || size == 0) {
			// EncodeIdx may allocate per column for oversized shards.
			break
		}
		if cols == 0 {
			stride := missing + width
			buf = extendSymbol(buf[:0], count*stride)
			for i := range dst {
				dst[i] = buf[i*stride+missing : (i+1)*stride]
			}
		}
		matrix := matrixForBlock(first, cols, block, count)
		if size == 0 {
			w.encodeColumns(matrix, part, dst)
		} else {
			w.encodeBlock(matrix, part, dst, size, span, cols == 0 && size == span)
		}
		cols = end
	}
	if cols == 0 {
		return nil
	}
	// A few trailing columns do not justify another matrix.
	f, coeff := fecTables(), repairRows()
	for j, d := range dst {
		for i, p := range src[cols:] {
			f.addSymbol(&w.parity, d, p, coeff[first+j][cols+i])
		}
	}
	return buf
}

// When lengths vary widely, form one padded symbol at a time. Including
// its length lets EncodeIdx update all the rows in one pass. A shorter
// column contributes zero to the unvisited suffix of each output.
func (w *stripeFEC) encodeColumns(m *repairMatrix, src, dst [][]byte) {
	if len(w.shards) < len(dst) {
		w.shards = make([][]byte, repairBatchSize)
	}
	parity := w.shards[:len(dst)]
	span := sourceCapacity(len(dst[0]))
	w.partial = extendSymbol(w.partial[:0], (len(dst)+1)*span)
	column := w.partial[:0:span]
	for j := range parity {
		parity[j] = w.partial[(j+1)*span : (j+2)*span]
	}
	for i, p := range src {
		if len(p) == 0 {
			continue
		}
		b := be.AppendUint16(column, uint16(len(p)))
		b = append(b, p...)
		b = extendSymbol(b, sourceCapacity(len(b)))
		for j := range parity {
			parity[j] = parity[j][:len(b)]
		}
		if err := m.encoder.EncodeIdx(b, i, parity); err != nil {
			panic(err)
		}
	}
	for j, d := range dst {
		subtle.XORBytes(d, d, parity[j][:len(d)])
	}
	clearSymbols(parity)
}

// Encode overwrites its output. Only the first block can write directly
// to the destination, and only if no padding needs to be discarded.
func (w *stripeFEC) encodeBlock(m *repairMatrix, src, dst [][]byte, size, span int, direct bool) {
	inputs, zeroSize := 0, 0
	if len(src) == len(m.rows[0]) {
		inputs, zeroSize = len(src), span
	}
	if len(w.shards) < inputs+len(dst) {
		w.shards = make([][]byte, min(gfSize, inputs+repairBatchSize))
	}
	shards := w.shards[:inputs+len(dst)]
	parity := shards[inputs:]
	space := zeroSize
	if !direct {
		space += len(dst) * span
	}
	if cap(w.partial) < space {
		w.partial = make([]byte, space)
	}
	w.partial = w.partial[:space]
	zero, tmp := w.partial[:zeroSize], w.partial[zeroSize:]
	for i, d := range dst {
		if direct {
			parity[i] = d[symbolLengthSize:][:size]
		} else {
			parity[i] = tmp[i*span : (i+1)*span]
		}
	}
	if inputs != 0 {
		for i := range zero {
			zero[i] = 0
		}
		for i, p := range src {
			if len(p) < size {
				p = zero
			}
			shards[i] = p[:span]
		}
		m.encode(shards)
	} else {
		// Skip short and missing columns. EncodeIdx accumulates into parity.
		for i := range tmp {
			tmp[i] = 0
		}
		for i, p := range src {
			if len(p) < size {
				continue
			}
			if err := m.encoder.EncodeIdx(p[:span], i, parity); err != nil {
				panic(err)
			}
		}
	}
	clearSymbols(shards)

	// Start with a common length, excluding the unused matrix columns.
	f := fecTables()
	for j, d := range dst {
		sum := m.sum[j]
		for _, c := range m.rows[j][len(src):] {
			sum ^= c
		}
		f.addLength(d, size, sum)
		if !direct {
			body := d[symbolLengthSize:][:size]
			subtle.XORBytes(body, body, tmp[j*span:][:size])
		}
	}
	w.addTails(m, src, dst, size)
}

// Short inputs were replaced by zeroes. Add them in full and combine
// length corrections for longer inputs with the same number of extra bytes.
func (w *stripeFEC) addTails(m *repairMatrix, src, dst [][]byte, size int) {
	f := fecTables()
	var sums [maxRepairTail][repairBatchSize]byte
	for i, p := range src {
		if len(p) == size {
			continue
		}
		if len(p) < size {
			for j, d := range dst {
				c := m.rows[j][i]
				f.addLength(d, size^len(p), c)
				f.addScaled(&w.parity, d[symbolLengthSize:], p, c)
			}
			continue
		}
		tail := p[size:]
		sum := &sums[len(tail)-1]
		for j, d := range dst {
			c := m.rows[j][i]
			sum[j] ^= c
			body := d[symbolLengthSize+size:][:len(tail)]
			f.addShort(body, tail, c)
		}
	}
	for j, d := range dst {
		for k := range sums[:len(d)-symbolLengthSize-size] {
			if c := sums[k][j]; c != 0 {
				f.addLength(d, size^(size+k+1), c)
			}
		}
	}
}
