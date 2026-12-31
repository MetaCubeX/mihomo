package tsubasa

import (
	"bytes"
	"crypto/subtle"

	"github.com/metacubex/mihomo/common/once"

	"github.com/klauspost/reedsolomon"
)

const (
	gfSize        = 1 << 8
	fecBlockSize  = 32  // bytes per block for shard multiplication
	minScaleBytes = 256 // avoid clearing and copying scratch for short pivot rows
)

// EncodeIdx can process full blocks without extending the wire symbol.
// UDP sources have zero padding. Stream repairs discard any extra output.
func sourceCapacity(n int) int {
	if n < fecBlockSize {
		return n
	}
	return (n + fecBlockSize - 1) &^ (fecBlockSize - 1)
}

type fecCode struct {
	encoder reedsolomon.Encoder
	product [gfSize][gfSize]byte
	inverse [gfSize]byte
}

func newFECEncoder(rows [][]byte) reedsolomon.Encoder {
	enc, err := reedsolomon.New(len(rows[0]), len(rows), reedsolomon.WithCustomMatrix(rows),
		reedsolomon.WithInversionCache(false), reedsolomon.WithMinSplitSize(maxPacketSize))
	if err != nil {
		panic(err)
	}
	return enc
}

// A single parity row [1, 2, ..., 255] covers every nonzero coefficient
// in Tsubasa's GF(256). Each column selects a multiplier, independent of
// the number of sources in a group.
var fecTables = once.OnceValue(func() *fecCode {
	f := new(fecCode)
	for i := range f.product[1] {
		f.product[1][i] = byte(i)
	}
	f.inverse[1] = 1
	f.encoder = newFECEncoder([][]byte{f.product[1][1:]})

	// Encode all byte values once for lengths, sparse rows and short inputs.
	var parity [1][]byte
	for i := 2; i < gfSize; i++ {
		parity[0] = f.product[i][:]
		if err := f.encoder.EncodeIdx(f.product[1][:], i-1, parity[:]); err != nil {
			panic(err)
		}
		f.inverse[i] = byte(bytes.IndexByte(parity[0], 1))
	}
	return f
})

// Reuse the single parity slice header across a whole repair or elimination.
// The bytes belong to the caller and only the source-length prefix changes.
type fecParity [1][]byte

func (f *fecCode) addScaled(p *fecParity, dst, src []byte, c byte) {
	if c == 0 || len(src) == 0 {
		return
	}
	if c == 1 {
		subtle.XORBytes(dst, dst, src)
		return
	}
	dst = dst[:len(src)]
	// Tiny symbols cost less to look up than to submit as a shard.
	if len(src) < fecBlockSize {
		f.addShort(dst, src, c)
		return
	}

	p[0] = dst
	f.addColumn(p, src, c)
	p[0] = nil
}

// Each step is a two-term sum. The current parity is the contribution
// of column 0 (coefficient 1). Adding column c-1 gives dst XOR (c * src),
// even when successive packets use the same nonzero coefficient.
func (f *fecCode) addColumn(p *fecParity, src []byte, c byte) {
	if err := f.encoder.EncodeIdx(src, int(c)-1, p[:]); err != nil {
		panic(err)
	}
}

func (f *fecCode) addShort(dst, src []byte, c byte) {
	mul := &f.product[c]
	for i, v := range src {
		dst[i] ^= mul[v]
	}
}

func (f *fecCode) addLength(dst []byte, n int, c byte) {
	mul := &f.product[c]
	dst[0] ^= mul[byte(n>>8)]
	dst[1] ^= mul[byte(n)]
}

func (f *fecCode) addSymbol(p *fecParity, dst, src []byte, c byte) {
	f.addLength(dst, len(src), c)
	f.addScaled(p, dst[symbolLengthSize:], src, c)
}

// EncodeIdx needs separate input and output. Reuse the scratch buffer
// for long pivot rows and keep small or one-off solves in place.
func (f *fecCode) scale(p *fecParity, b []byte, c byte, scratch *[]byte) {
	if c == 1 {
		return
	}
	if scratch != nil && len(b) >= minScaleBytes {
		*scratch = extendSymbol((*scratch)[:0], len(b))
		f.addScaled(p, *scratch, b, c)
		copy(b, *scratch)
		return
	}
	mul := &f.product[c]
	for i, v := range b {
		b[i] = mul[v]
	}
}

// Full-width inputs share the same EncodeIdx output and contribute
// their length once, multiplied by the sum of their coefficients.
// Width is the original length even when a shard spans a full final block.
type symbolSum struct {
	code   *fecCode
	parity *fecParity
	dst    []byte
	width  int
	sum    byte
}

func (f *fecCode) startSum(p *fecParity, dst []byte, width int) symbolSum {
	return symbolSum{code: f, parity: p, dst: dst, width: width}
}

func (s *symbolSum) add(src []byte, n int, c byte) {
	if n == s.width && n >= fecBlockSize {
		if s.parity[0] == nil {
			s.parity[0] = s.dst[symbolLengthSize:]
		}
		s.sum ^= c
		s.code.addColumn(s.parity, src[:len(s.parity[0])], c)
		return
	}
	s.code.addLength(s.dst, n, c)
	s.code.addScaled(s.parity, s.dst[symbolLengthSize:], src, c)
}

func (s *symbolSum) finish() {
	s.code.addLength(s.dst, s.width, s.sum)
	s.parity[0] = nil
}
