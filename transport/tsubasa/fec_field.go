package tsubasa

import (
	"bytes"
	"crypto/subtle"

	"github.com/metacubex/mihomo/common/once"

	"github.com/klauspost/reedsolomon"
)

const (
	gfSize       = 1 << 8
	fecBlockSize = 32 // bytes per block for shard multiplication
)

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

	// Each step is a separate two-term sum. The current dst is the partial
	// parity for column 0 (coefficient 1). Adding column c-1 once gives
	// dst XOR (c * src), even when successive packets use the same c.
	p[0] = dst
	if err := f.encoder.EncodeIdx(src, int(c)-1, p[:]); err != nil {
		panic(err)
	}
	p[0] = nil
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

func (f *fecCode) scale(b []byte, c byte) {
	if c == 1 {
		return
	}
	mul := &f.product[c]
	for i, v := range b {
		b[i] = mul[v]
	}
}
