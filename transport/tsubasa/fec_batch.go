package tsubasa

import (
	"crypto/subtle"
	"sync"

	"github.com/metacubex/mihomo/common/once"

	"github.com/klauspost/reedsolomon"
)

const (
	// A custom GF(256) matrix must fit both the inputs and the outputs
	// in 256 shards. EncodeIdx handles the last few inputs of a full stripe.
	repairBatchSize  = 4
	repairBlockSize  = gfSize - repairBatchSize
	repairBlocks     = 2 * maxStripeSize / repairBlockSize
	repairBatchLimit = 16 // cache the first four batches, regardless of stripe count
	repairAlignment  = 2 * fecBlockSize
	minBatchBytes    = 256 // smaller shards rarely repay the matrix setup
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

// Indexed by group of four seeds, number of outputs (2..4) and input block.
// A peer cannot cause arbitrary matrices to be cached.
var repairMatrices [repairBatchLimit / repairBatchSize][repairBatchSize - 1][repairBlocks]repairMatrix

func matrixForBlock(first, offset, count int) *repairMatrix {
	m := &repairMatrices[first/repairBatchSize][count-2][offset/repairBlockSize]
	m.once.Do(func() {
		rows := make([][]byte, count)
		for j := range rows {
			rows[j] = repairRows()[first+j][offset : offset+repairBlockSize]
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

// Only full-width columns share the parity slice. For a short tail,
// processing it directly costs less than setting up a padded output.
func columnSpan(src [][]byte, width int) int {
	if width < minBatchBytes || width%fecBlockSize < fecBlockSize/4 {
		return width
	}
	span := sourceCapacity(width)
	for _, p := range src {
		if len(p) == width && cap(p) < span {
			return width
		}
	}
	return span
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
	if len(src) < repairBlockSize || len(src) > 2*maxStripeSize || width < minBatchBytes {
		return 0, 0
	}
	// Odd halves and variable-length packet headers can shift the end
	// of a full packet by a few bytes. Code those bytes separately.
	const maxTail = 4
	size = width
	full, capacity := 0, maxPacketSize
	for _, p := range src {
		if len(p) >= width-maxTail {
			size = min(size, len(p))
			capacity = min(capacity, cap(p))
			full++
		}
	}
	// Fall back when more than a quarter of the columns need separate work.
	if full*4 < len(src)*3 {
		return 0, 0
	}
	// Stripe buffers are retained under the session lock. Encode works
	// byte by byte, so bytes beyond size can be read without zeroing
	// them as long as we discard the corresponding output.
	// The AVX2 loops in reedsolomon's Encode process 32 bytes at a time
	// for four outputs and 64 bytes for two or three outputs.
	alignment := repairAlignment
	if count == repairBatchSize {
		alignment = fecBlockSize
	}
	span = (size + alignment - 1) &^ (alignment - 1)
	if span <= capacity {
		return size, span
	}
	return size, size
}

func matchingRepairs(rs []repair) (int, int) {
	if len(rs) < 2 {
		return 0, 0
	}
	for start := 0; start < repairBatchLimit; start += repairBatchSize {
		if rs[0].seed != repairSeed(0, start) {
			continue
		}
		count := 1
		for count < min(len(rs), repairBatchSize) && rs[count].seed == repairSeed(0, start+count) {
			count++
		}
		return start, count
	}
	return 0, 0
}

// encodeBatch forms consecutive repair symbols. On receive, reserve space for
// the missing coefficients before each symbol so it can be solved in place.
func (w *stripeFEC) encodeBatch(buf []byte, src [][]byte, first, count, width, missing int) []byte {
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
	cols := w.encodeBlocks(src, dst, first, size, span)
	// Each matrix row already includes size times its coefficient sum.
	// XOR the difference for every other length, including missing inputs.
	for i, p := range src {
		if i < cols && len(p) == size {
			continue
		}
		for j, d := range dst {
			c := coeff[first+j][i]
			if i >= cols {
				f.addSymbol(&w.parity, d, p, c)
				continue
			}
			f.addLength(d, size^len(p), c)
			if len(p) < size {
				f.addScaled(&w.parity, d[symbolLengthSize:], p, c)
			} else {
				f.addShort(d[symbolLengthSize+size:], p[size:], c)
			}
		}
	}
	return buf
}

// A short or missing input contributes zero to the matrix. Each call
// to Encode overwrites parity, so combine its valid prefix with XOR.
func (w *stripeFEC) encodeBlocks(src, dst [][]byte, first, size, span int) int {
	if w.shards == nil {
		w.shards = make([][]byte, repairBlockSize+repairBatchSize)
	}
	shards := w.shards[:repairBlockSize+len(dst)]
	cols := len(src) / repairBlockSize * repairBlockSize
	space := span
	if span != size || cols > repairBlockSize {
		space += len(dst) * span
	}
	if cap(w.partial) < space {
		w.partial = make([]byte, space)
	}
	w.partial = w.partial[:space]
	zero := w.partial[:span]
	for i := range zero {
		zero[i] = 0
	}
	f := fecTables()
	for off := 0; off < cols; off += repairBlockSize {
		for i, p := range src[off : off+repairBlockSize] {
			if len(p) < size {
				p = zero
			}
			shards[i] = p[:span]
		}
		direct := off == 0 && size == span
		for i, d := range dst {
			if direct {
				shards[repairBlockSize+i] = d[symbolLengthSize:][:size]
			} else {
				shards[repairBlockSize+i] = w.partial[(i+1)*span : (i+2)*span]
			}
		}
		matrix := matrixForBlock(first, off, len(dst))
		matrix.encode(shards)
		for i, d := range dst {
			f.addLength(d, size, matrix.sum[i])
			if !direct {
				body := d[symbolLengthSize:][:size]
				subtle.XORBytes(body, body, w.partial[(i+1)*span:][:size])
			}
		}
	}
	clearSymbols(shards)
	return cols
}
