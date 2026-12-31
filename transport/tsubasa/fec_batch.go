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
	repairBatchLimit = 16  // cache the first four batches, regardless of stripe count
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
}

// Indexed by group of four seeds, number of outputs (2..4) and input block.
// A peer cannot cause arbitrary matrices to be cached.
var repairMatrices [repairBatchLimit / repairBatchSize][repairBatchSize - 1][repairBlocks]repairMatrix

func encodeRepairBlock(shards [][]byte, first, offset int) {
	count := len(shards) - repairBlockSize
	m := &repairMatrices[first/repairBatchSize][count-2][offset/repairBlockSize]
	m.once.Do(func() {
		rows := make([][]byte, count)
		for j := range rows {
			rows[j] = repairRows()[first+j][offset : offset+repairBlockSize]
		}
		m.encoder = newFECEncoder(rows)
	})
	// A long scalar tail costs more than a second Encode. Encode overwrites
	// parity, so the last two blocks can safely overlap the aligned prefix.
	const blockSize = 2 * fecBlockSize
	n := len(shards[0])
	if n%fecBlockSize >= fecBlockSize/2 {
		for i, p := range shards {
			shards[i] = p[:n&^(blockSize-1)]
		}
		if err := m.encoder.Encode(shards); err != nil {
			panic(err)
		}
		for i, p := range shards {
			shards[i] = p[n-blockSize : n]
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

// Pick the common prefix of the full packets or their two halves. If
// many packets are short, adding them individually costs less.
func batchPrefix(src [][]byte, width int) int {
	if len(src) < repairBlockSize || len(src) > 2*maxStripeSize || width < minBatchBytes {
		return 0
	}
	// Odd halves and variable-length packet headers can shift the end
	// of a full packet by a few bytes. Code those bytes separately.
	const maxTail = 4
	size, full := width, 0
	for _, p := range src {
		if len(p) >= width-maxTail {
			size = min(size, len(p))
			full++
		}
	}
	// Fall back when more than a quarter of the columns need separate work.
	if full*4 < len(src)*3 {
		return 0
	}
	return size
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
	size := batchPrefix(src, width-symbolLengthSize)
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

	cols := w.encodeBlocks(src, dst, first, size)
	f := fecTables()
	coeff := repairRows()
	for j, d := range dst {
		row := &coeff[first+j]
		var sum byte
		for i, p := range src {
			c := row[i]
			switch {
			case i >= cols || len(p) < size:
				if len(p) > 0 {
					f.addSymbol(&w.parity, d, p, c)
				}
			case len(p) == size:
				// Combine the coefficients before coding a repeated length.
				sum ^= c
			default:
				f.addLength(d, len(p), c)
				f.addShort(d[symbolLengthSize+size:], p[size:], c)
			}
		}
		f.addLength(d, size, sum)
	}
	return buf
}

// Encode overwrites parity. For split packets a second input block
// contributes to the same symbols, so accumulate its results with XOR.
// Short and missing columns are represented by a shared zero shard.
func (w *stripeFEC) encodeBlocks(src, dst [][]byte, first, size int) int {
	if w.shards == nil {
		w.shards = make([][]byte, repairBlockSize+repairBatchSize)
	}
	shards := w.shards[:repairBlockSize+len(dst)]
	cols := len(src) / repairBlockSize * repairBlockSize
	space := size
	if cols > repairBlockSize {
		space += size * len(dst)
	}
	if len(w.partial) < space {
		w.partial = make([]byte, space)
	}
	zero := w.partial[:size]
	for i := range zero {
		zero[i] = 0
	}
	for off := 0; off < cols; off += repairBlockSize {
		for i, p := range src[off : off+repairBlockSize] {
			if len(p) < size {
				p = zero
			}
			shards[i] = p[:size]
		}
		for i, d := range dst {
			if off == 0 {
				shards[repairBlockSize+i] = d[symbolLengthSize:][:size]
			} else {
				shards[repairBlockSize+i] = w.partial[(i+1)*size : (i+2)*size]
			}
		}
		encodeRepairBlock(shards, first, off)
		if off != 0 {
			for i, d := range dst {
				body := d[symbolLengthSize:][:size]
				subtle.XORBytes(body, body, w.partial[(i+1)*size:(i+2)*size])
			}
		}
	}
	clearSymbols(shards)
	return cols
}
