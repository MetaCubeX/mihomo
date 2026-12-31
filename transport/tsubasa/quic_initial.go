package tsubasa

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"sort"

	"golang.org/x/crypto/hkdf"
)

// The QUIC look uses RFC 9001 Initial protection only. The Handshake packet
// carries the authenticated Tsubasa reply; its keys are not TLS traffic keys.
const (
	quicVersion          = 1
	quicVersion2         = 0x6b3343cf
	quicMinInitialSize   = 1200
	quicMaxCIDSize       = 20
	quicCIDSize          = 8
	quicFlowSize         = 4
	quicClientHeaderSize = 1 + quicCIDSize

	quicLongBit        = 0x80
	quicFixedBit       = 0x40
	quicHeaderMask     = quicLongBit | quicFixedBit
	quicLongTypeMask   = 0xf0
	quicShortProtected = 0x1f
	quicLongProtected  = 0x0f
	quicPNMask         = 0x03
	quicReservedBits   = 0x0c

	quicVersionHeaderSize = 1 + 4                     // flags, version
	quicLongBaseSize      = quicVersionHeaderSize + 2 // both CID lengths
	quicLengthSize        = 2                         // always use a two-byte packet length
	quicMaxPNSize         = 4
	quicSampleEnd         = quicMaxPNSize + aes.BlockSize

	quicPadding = 0x00
	quicPing    = 0x01
	quicAck     = 0x02
	quicAckECN  = 0x03
	quicCrypto  = 0x06

	quicVarintBits      = 6 // value bits in the first byte
	quicSmallLimit      = 1 << quicVarintBits
	quicTwoBytePrefix   = 0x4000
	quicFourBytePrefix  = 0x80000000
	quicEightBytePrefix = 0xc000000000000000

	initialSize     = 1250
	maxCryptoStream = 8192
	initialPacket   = 0xc0
	earlyPacket     = 0xd0
	handshakeLong   = 0xe0
	retryPacket     = 0xf0 // Handshake in QUIC v2
)

// RFC 9001 §5.2, QUIC version 1.
var initialSalt = []byte{
	0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
	0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
}

func appendQUIC(b []byte, n uint64) []byte {
	switch {
	case n < quicSmallLimit:
		return append(b, byte(n))
	case n < 1<<14:
		return be.AppendUint16(b, quicTwoBytePrefix|uint16(n))
	case n < 1<<30:
		return be.AppendUint32(b, quicFourBytePrefix|uint32(n))
	default:
		return be.AppendUint64(b, quicEightBytePrefix|n)
	}
}

func (r *cursor) quicInt() uint64 {
	first := r.u8()
	size := 1 << (first >> quicVarintBits)
	n := uint64(first & (quicSmallLimit - 1))
	for _, v := range r.take(size - 1) {
		n = n<<8 | uint64(v)
	}
	return n
}

func (r *cursor) quicVector() []byte {
	n := r.quicInt()
	if n > uint64(len(r.b)) {
		r.bad = true
		return nil
	}
	return r.take(int(n))
}

func tlsExpand(secret []byte, label string, n int) []byte {
	const prefix = "tls13 "
	info := be.AppendUint16(nil, uint16(n))
	info = append(info, byte(len(prefix)+len(label)))
	info = append(info, prefix...)
	info = append(info, label...)
	return expand(secret, string(append(info, 0)), n)
}

type initialKeys struct {
	aead cipher.AEAD
	hp   cipher.Block
	iv   [gcmNonceSize]byte
}

func initialSecret(dcid []byte, client bool) initialKeys {
	label := "server in"
	if client {
		label = "client in"
	}
	prk := hkdf.Extract(sha256.New, dcid, initialSalt)
	secret := tlsExpand(prk, label, sha256.Size)
	k := initialKeys{aead: gcm(tlsExpand(secret, "quic key", 16)), hp: block(tlsExpand(secret, "quic hp", 16))}
	copy(k.iv[:], tlsExpand(secret, "quic iv", len(k.iv)))
	return k
}

func (k initialKeys) nonce(number uint64) []byte {
	counter := k.iv[len(k.iv)-8:]
	be.PutUint64(counter, be.Uint64(counter)^number)
	return k.iv[:]
}

type longPacket struct {
	kind       byte
	dcid, scid []byte
	data       []byte
	pnOffset   int
}

func parseLong(b []byte) (longPacket, bool) {
	r := cursor{b: b}
	p := longPacket{kind: r.u8() & quicLongTypeMask}
	if (p.kind != initialPacket && p.kind != handshakeLong) || r.u32() != quicVersion {
		return p, false
	}
	p.dcid, p.scid = r.vector8(), r.vector8()
	if p.kind == initialPacket {
		r.quicVector() // token
	}
	length := len(r.quicVector())
	if r.bad || len(p.dcid) > quicMaxCIDSize || len(p.scid) > quicMaxCIDSize || length < quicSampleEnd {
		return p, false
	}
	p.data = b[:len(b)-len(r.b)]
	p.pnOffset = len(p.data) - length
	return p, true
}

func longHeader(kind byte, dcid, scid []byte, size, n int) []byte {
	return longTokenHeader(kind, dcid, scid, nil, size, n)
}

func longTokenHeader(kind byte, dcid, scid, token []byte, size, n int) []byte {
	b := make([]byte, 0, size)
	b = be.AppendUint32(append(b, kind|byte(n-1)), quicVersion)
	b = append(b, byte(len(dcid)))
	b = append(b, dcid...)
	b = append(b, byte(len(scid)))
	b = append(b, scid...)
	if kind == initialPacket {
		b = append(appendQUIC(b, uint64(len(token))), token...)
	}
	return be.AppendUint16(b, quicTwoBytePrefix|uint16(size-len(b)-quicLengthSize))
}

func protectLong(hp cipher.Block, b []byte, at, n int) {
	var mask [aes.BlockSize]byte
	hp.Encrypt(mask[:], b[at+quicMaxPNSize:at+quicSampleEnd])
	b[0] ^= mask[0] & quicLongProtected
	for i := 0; i < n; i++ {
		b[at+i] ^= mask[i+1]
	}
}

func (p longPacket) unmask(hp cipher.Block) ([]byte, uint64) {
	var mask [aes.BlockSize]byte
	hp.Encrypt(mask[:], p.data[p.pnOffset+quicMaxPNSize:p.pnOffset+quicSampleEnd])
	first := p.data[0] ^ (mask[0] & quicLongProtected)
	n := int(first&quicPNMask) + 1
	header := append([]byte(nil), p.data[:p.pnOffset+n]...)
	header[0] = first
	var number uint64
	for i := 0; i < n; i++ {
		header[p.pnOffset+i] ^= mask[i+1]
		number = number<<8 | uint64(header[p.pnOffset+i])
	}
	return header, number
}

func (k initialKeys) seal(dcid, scid []byte, number uint64, frames []byte) []byte {
	return k.sealSize(dcid, scid, nil, number, frames, initialSize)
}

func (k initialKeys) sealSize(dcid, scid, token []byte, number uint64, frames []byte, size int) []byte {
	n := 1
	if number == 2 && len(scid) == 0 || number >= 1<<8 {
		n = 2
	}
	b := longTokenHeader(initialPacket, dcid, scid, token, size, n)
	at := len(b)
	for i := n - 1; i >= 0; i-- {
		b = append(b, byte(number>>(8*i)))
	}
	if len(b)+len(frames)+k.aead.Overhead() > size {
		return nil
	}
	plaintext := make([]byte, size-len(b)-k.aead.Overhead())
	copy(plaintext, frames)
	b = k.aead.Seal(b, k.nonce(number), plaintext, b)
	protectLong(k.hp, b, at, n)
	return b
}

func (k initialKeys) open(p longPacket) ([]byte, uint64, bool) {
	header, number := p.unmask(k.hp)
	if header[0]&quicReservedBits != 0 {
		return nil, 0, false
	}
	b, err := k.aead.Open(nil, k.nonce(number), p.data[len(header):], header)
	return b, number, err == nil
}

func cryptoFrame(b []byte, off int, data []byte) []byte {
	b = appendQUIC(append(b, quicCrypto), uint64(off))
	return append(appendQUIC(b, uint64(len(data))), data...)
}

type cryptoStream struct {
	data       [maxCryptoStream]byte
	filled     [maxCryptoStream / 64]uint64
	contiguous int
	numbers    []uint64
}

func (s *cryptoStream) frames(body []byte, pn uint64) bool {
	return s.parseFrames(body, pn, nil)
}

func (s *cryptoStream) parseFrames(body []byte, pn uint64, shape *packetShape) bool {
	r := cursor{b: body}
	for len(r.b) > 0 && !r.bad {
		switch kind := r.quicInt(); kind {
		case quicPadding, quicPing:
		case quicAck, quicAckECN:
			// Initial ACK ranges never refer to application data.
			r.quicInt()
			r.quicInt()
			count := r.quicInt()
			r.quicInt()
			if count > uint64(len(r.b)/2) {
				return false
			}
			for ; count > 0; count-- {
				r.quicInt()
				r.quicInt()
			}
			if kind == quicAckECN {
				r.quicInt()
				r.quicInt()
				r.quicInt()
			}
		case quicCrypto:
			off := r.quicInt()
			wide := len(r.b) > 0 && r.b[0]>>quicVarintBits == 1
			data := r.quicVector()
			if r.bad || off+uint64(len(data)) > maxCryptoStream {
				return false
			}
			if shape != nil {
				shape.wide = shape.wide || wide && len(data) < quicSmallLimit
				shape.parts = append(shape.parts, cryptoPart{int(off), len(data)})
			}
			for i, v := range data {
				at := int(off) + i
				s.data[at] = v
				s.filled[at/64] |= 1 << (at % 64)
			}
		default:
			return false
		}
	}
	if r.bad {
		return false
	}
	for s.contiguous < len(s.data) && s.filled[s.contiguous/64]&(1<<(s.contiguous%64)) != 0 {
		s.contiguous++
	}
	for _, n := range s.numbers {
		if n == pn {
			return true
		}
	}
	if len(s.numbers) < 32 {
		s.numbers = append(s.numbers, pn)
	}
	return true
}

func (s *cryptoStream) hello() ([]byte, int) {
	if s.contiguous < tlsHandshakeHeaderSize {
		return nil, 0
	}
	r := cursor{b: s.data[1:tlsHandshakeHeaderSize]}
	size := tlsHandshakeHeaderSize + int(r.u24())
	if size > maxCryptoStream {
		return nil, 0
	}
	if size > s.contiguous {
		return s.data[:s.contiguous], size - s.contiguous
	}
	return s.data[:size], 0
}

func (s *cryptoStream) ack() []byte {
	if len(s.numbers) == 0 {
		return nil
	}
	ns := s.numbers
	sort.Slice(ns, func(i, j int) bool { return ns[i] > ns[j] })
	b := appendQUIC([]byte{quicAck}, ns[0])
	b = append(b, 0, 0)
	count := len(b) - 1
	first := ns[0]
	for i, n := range ns {
		if i+1 == len(ns) || ns[i+1]+1 < n {
			b = appendQUIC(b, first-n)
			if i+1 < len(ns) {
				b[count]++
				first = ns[i+1]
				b = appendQUIC(b, n-first-2)
			}
		}
	}
	return b
}
