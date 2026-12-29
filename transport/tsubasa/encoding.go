package tsubasa

import (
	"encoding/binary"
	"math/bits"
)

// cursor never advances past the input. All wire lengths go through take
// before indexing, including those received before authentication.
type cursor struct {
	b   []byte
	bad bool
}

func (r *cursor) take(n int) []byte {
	if n < 0 || n > len(r.b) {
		r.bad = true
		r.b = nil
		return nil
	}
	s := r.b[:n:n]
	r.b = r.b[n:]
	return s
}

func (r *cursor) u8() byte {
	if b := r.take(1); b != nil {
		return b[0]
	}
	return 0
}

func (r *cursor) u16() int {
	if b := r.take(2); b != nil {
		return int(be.Uint16(b))
	}
	return 0
}

func (r *cursor) u24() uint32 {
	if b := r.take(3); b != nil {
		return uint32(b[0])<<16 | uint32(be.Uint16(b[1:]))
	}
	return 0
}

func (r *cursor) u32() uint32 {
	if b := r.take(4); b != nil {
		return be.Uint32(b)
	}
	return 0
}

func (r *cursor) u64() uint64 {
	if b := r.take(8); b != nil {
		return be.Uint64(b)
	}
	return 0
}

func (r *cursor) varint() uint64 {
	v, n := binary.Uvarint(r.b)
	if n < 1 {
		r.b = nil
		r.bad = true
		return 0
	}
	r.b = r.b[n:]
	return v
}

func (r *cursor) vector8() []byte {
	return r.take(int(r.u8()))
}

func (r *cursor) vector16() []byte {
	return r.take(r.u16())
}

func (r *cursor) vector() []byte {
	n := r.varint()
	if n > uint64(len(r.b)) {
		r.bad = true
		r.b = nil
		return nil
	}
	return r.take(int(n))
}

func varintSize(n uint64) int {
	return (bits.Len64(n|1) + 6) / 7
}

func appendInts(b []byte, values ...uint64) []byte {
	for _, value := range values {
		b = binary.AppendUvarint(b, value)
	}
	return b
}

func append24(b []byte, value uint32) []byte {
	return append(b, byte(value>>16), byte(value>>8), byte(value))
}

func appendVector(b, data []byte) []byte {
	return append(be.AppendUint16(b, uint16(len(data))), data...)
}

func appendField(b []byte, tag byte, value []byte) []byte {
	return append(append(b, tag, byte(len(value))), value...)
}
