package tsubasa

import (
	"bytes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"math"
	"time"

	"github.com/metacubex/mlkem"
	"github.com/metacubex/randv2"
	"golang.org/x/exp/slices"
)

const (
	minHello            = 128
	maxHello            = 280
	thirdsSize          = 600 // including the outer prefix
	thirdsSpread        = 64
	thirdsParts         = 3
	clockSkew           = 120
	minHelloPayload     = 8 + sessionIDSize // timestamp and session ID or first fields
	minSealedHello      = gcmNonceSize + minHelloPayload + gcmTagSize
	x25519KeySize       = 32
	minHelloParts       = 8
	maxHelloParts       = 10
	helloPartLimit      = 1 << 8 // one-byte index including repairs
	helloPartHeaderSize = 1 + 1  // part count, index
	helloCapsSize       = 8

	helloVersions     = 1
	helloCapabilities = 2
	helloPath         = 3
	helloHere         = 4
	helloPiece        = 5
	helloSpare        = 6
	helloLongPiece    = 7
)

type hello struct {
	id       uint32
	refused  bool
	caps     uint64
	versions []byte
	piece    []byte
	path     []byte
	here     []byte
	spare    []uint16
}

func (h hello) payload(size int) []byte {
	b := be.AppendUint64(make([]byte, 0, size), uint64(time.Now().Unix()))
	if h.id != 0 || h.refused {
		b = be.AppendUint32(b, h.id)
	}
	b = appendField(b, helloVersions, h.versions)
	b = append(b, helloCapabilities, helloCapsSize)
	b = binary.LittleEndian.AppendUint64(b, h.caps)
	if h.path != nil {
		b = appendField(b, helloPath, h.path)
	}
	if h.here != nil {
		b = appendField(b, helloHere, h.here)
	}
	var tail []byte
	if len(h.piece) > math.MaxUint8 {
		// Only the count and index fit in the field. Leave at least
		// one zero between the last field and the piece at the end.
		b = appendField(b, helloLongPiece, h.piece[:helloPartHeaderSize])
		tail = h.piece[helloPartHeaderSize:]
	} else if h.piece != nil {
		b = appendField(b, helloPiece, h.piece)
	}
	if len(h.spare) > 0 {
		b = append(b, helloSpare, byte(2*len(h.spare)))
		for _, port := range h.spare {
			b = be.AppendUint16(b, port)
		}
	}
	if tail != nil {
		size = max(size-len(tail), len(b)+1)
	}
	if size > len(b) {
		b = append(b, make([]byte, size-len(b))...)
	}
	return append(b, tail...)
}

func parseHello(b []byte, reply bool) (hello, error) {
	var h hello
	if len(b) < minHelloPayload {
		return h, errMalformed
	}
	r := cursor{b: b}
	ts, now := int64(r.u64()), time.Now().Unix()
	if ts < now-clockSkew || ts > now+clockSkew {
		return h, errors.New("tsubasa: handshake timestamp out of range")
	}
	if reply {
		h.id = r.u32()
	}
	var longPiece bool
	for len(r.b) > 0 && r.b[0] != 0 {
		tag := r.u8()
		value := r.vector8()
		if r.bad {
			return h, errMalformed
		}
		switch tag {
		case helloVersions:
			h.versions = value
		case helloCapabilities:
			var bits [helloCapsSize]byte
			copy(bits[:], value)
			h.caps = binary.LittleEndian.Uint64(bits[:])
		case helloPath:
			h.path = value
		case helloHere:
			h.here = value
		case helloPiece, helloLongPiece:
			if h.piece != nil {
				return h, errMalformed
			}
			h.piece = value
			longPiece = tag == helloLongPiece
		case helloSpare:
			if reply && len(value)%2 == 0 {
				for ; len(value) > 0 && len(h.spare) < maxPorts; value = value[2:] {
					if port := be.Uint16(value); port != 0 && !slices.Contains(h.spare, port) {
						h.spare = append(h.spare, port)
					}
				}
			}
		}
	}
	if longPiece {
		size := mlkem.EncapsulationKeySize768
		if reply {
			size = mlkem.CiphertextSize768
		}
		width := helloPieceSize(h.piece, size)
		// The unparsed bytes must include the zero ending the fields.
		if len(h.piece) != helloPartHeaderSize || width == 0 || len(r.b) <= width {
			return h, errMalformed
		}
		h.piece = append(h.piece, r.b[len(r.b)-width:]...)
	}
	if reply {
		if h.id == 0 || len(h.versions) != 1 || h.versions[0] != wireVersion {
			return h, errVersion
		}
	} else if len(h.versions) != 2 || h.versions[0] > wireVersion || h.versions[1] < wireVersion {
		return h, errVersion
	}
	return h, nil
}

func (k *credentials) handshakeKey(clientPub, serverPub []byte, hybrid bool) cipher.AEAD {
	label := "tsubasa-handshake-v1|"
	if hybrid {
		if serverPub == nil {
			label += "tsubasa-hybrid-v1|init|"
		} else {
			label += "tsubasa-hybrid-v1|reply|"
		}
	}
	return gcm(expand(k.psk, label, 32, clientPub, serverPub))
}

func sealHello(aead cipher.AEAD, h hello, aad []byte, size int) []byte {
	nonce := randomBytes(aead.NonceSize())
	payload := h.payload(size - len(nonce) - aead.Overhead())
	return aead.Seal(nonce, nonce, payload, aad)
}

func decryptHello(aead cipher.AEAD, b, aad []byte) ([]byte, error) {
	if len(b) < aead.NonceSize()+aead.Overhead()+minHelloPayload {
		return nil, errMalformed
	}
	return aead.Open(nil, b[:aead.NonceSize()], b[aead.NonceSize():], aad)
}

func openHello(aead cipher.AEAD, b, aad []byte, reply bool) (hello, error) {
	p, err := decryptHello(aead, b, aad)
	if err != nil {
		return hello{}, err
	}
	return parseHello(p, reply)
}

// Native UDP uses a different AEAD nonce for each piece. A retransmission
// supplies additional parity so the receiver can complete a partial flight.
type pieces struct {
	count  int
	data   [][]byte
	parity []repair
	seen   [helloPartLimit]bool
}

func helloPieceSize(part []byte, size int) int {
	if len(part) < helloPartHeaderSize || part[0] == 0 || part[0] > 2*maxHelloParts {
		return 0
	}
	n := int(part[0])
	width := (size + n - 1) / n
	if part[1] >= part[0] {
		width += symbolLengthSize
	}
	return width
}

func (p *pieces) collect(part []byte, size int) bool {
	width := helloPieceSize(part, size)
	if width == 0 || len(part) != width+helloPartHeaderSize || p.seen[part[1]] {
		return false
	}
	n, i := int(part[0]), int(part[1])
	if p.data == nil {
		p.data = make([][]byte, n)
	}
	if n != len(p.data) {
		return false
	}
	p.seen[i] = true
	p.count++
	if i < n {
		p.data[i] = part[helloPartHeaderSize:]
	} else if len(p.parity) < n+4 {
		p.parity = append(p.parity, repair{repairSeed(0, i-n), part[helloPartHeaderSize:]})
	}
	return true
}

func (p *pieces) join(size int) []byte {
	if len(p.data) == 0 || !recoverSymbols(p.data, p.parity, false) {
		return nil
	}
	value := bytes.Join(p.data, nil)
	if len(value) < size {
		return nil
	}
	return value[:size]
}

func handshakePacket(aead cipher.AEAD, pub []byte, fields hello, parts [][]byte, index int) []byte {
	// The init's zero session ID and the reply's sealed ID occupy the
	// same space. Reserve room for a repair even when sending a source.
	size := x25519KeySize + minSealedHello + 2*fieldHeaderSize + len(fields.versions) + helloCapsSize
	if parts != nil {
		piece := helloPartHeaderSize + len(parts[0]) + symbolLengthSize
		size += fieldHeaderSize + piece
		if piece > math.MaxUint8 {
			size++ // end of fields before a long piece
		}
		var value []byte
		if index < len(parts) {
			value = parts[index]
		} else {
			value = encodeRepair(parts, repairSeed(0, index-len(parts)), false)
		}
		fields.piece = append([]byte{byte(len(parts)), byte(index)}, value...)
	}
	if size > maxHello {
		size += randv2.IntN(thirdsSpread)
	} else {
		size = max(minHello, size)
		size += randv2.IntN(maxHello - size + 1)
	}
	header := make([]byte, 0, size)
	if fields.id == 0 && !fields.refused {
		header = be.AppendUint32(header, 0)
	}
	header = append(header, pub...)
	return append(header, sealHello(aead, fields, pub, size-len(header))...)
}

type clientExchange struct {
	oneKey    bool
	returning bool
	*credentials
	caps      uint64
	mode      wireMode
	priv      *ecdh.PrivateKey
	kem       *mlkem.DecapsulationKey768
	ek        []byte
	request   cipher.AEAD
	parts     [][]byte
	sent      int
	serverKey []byte
	reply     hello
	join      []byte
	gone      bool
	received  pieces
}

func (k *credentials) initiate(mode wireMode, caps uint64) (*clientExchange, error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	kem, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	x := &clientExchange{credentials: k, caps: caps, mode: mode, priv: key, kem: kem, ek: kem.EncapsulationKey().Bytes()}
	x.request = k.handshakeKey(key.PublicKey().Bytes(), nil, mode == quic)
	return x, nil
}

func (k *credentials) initiateNative(mode wireMode, caps uint64, thirds bool) (*clientExchange, error) {
	x, err := k.initiate(mode, caps)
	if err != nil {
		return nil, err
	}
	n := thirdsParts
	if !thirds || caps&capThirds == 0 {
		n = minHelloParts + randv2.IntN(maxHelloParts-minHelloParts+1)
	}
	x.parts = splitSymbols(x.ek, n)
	return x, nil
}

func requestFields(caps uint64) hello {
	return hello{versions: []byte{wireVersion, wireVersion}, caps: caps}
}

func (x *clientExchange) flight() [][]byte {
	if len(x.parts) == thirdsParts {
		return x.packets(3*thirdsParts + randv2.IntN(3))
	}
	return x.packets(2*len(x.parts) + randv2.IntN(5))
}

func (x *clientExchange) packets(count int) [][]byte {
	packets := make([][]byte, 0, count)
	for i := 0; i < cap(packets) && x.sent < helloPartLimit; i++ {
		p := handshakePacket(x.request, x.priv.PublicKey().Bytes(), requestFields(x.caps), x.parts, x.sent)
		packets = append(packets, x.wrapLong(x.mode, p))
		x.sent++
	}
	return packets
}

func (x *clientExchange) readReply(b []byte) (*wire, error) {
	if len(b) > thirdsSize {
		return nil, nil
	}
	if x.mode != raw {
		b = x.unwrapLong(b)
	}
	if len(b) < minHello {
		return nil, nil
	}
	pub := b[:x25519KeySize]
	aead := x.handshakeKey(x.priv.PublicKey().Bytes(), pub, false)
	h, err := openHello(aead, b[x25519KeySize:], pub, true)
	if errors.Is(err, errVersion) {
		return nil, err
	}
	if err != nil {
		return nil, nil
	}
	if h.caps&capStream == 0 {
		return nil, ErrNoStreams
	}
	if len(h.piece) == 0 {
		return x.finish(h, pub, nil)
	}
	if x.serverKey == nil {
		x.serverKey = bytes.Clone(pub)
		x.reply = h
	}
	if !bytes.Equal(x.serverKey, pub) || x.reply.id != h.id || x.reply.caps != h.caps {
		return nil, nil
	}
	if !x.received.collect(h.piece, mlkem.CiphertextSize768) {
		return nil, nil
	}
	ct := x.received.join(mlkem.CiphertextSize768)
	if ct == nil {
		return nil, nil
	}
	return x.finish(h, pub, ct)
}

func (x *clientExchange) finish(h hello, pub, ct []byte) (*wire, error) {
	caps := h.caps & x.caps
	if caps&capStream == 0 {
		return nil, ErrNoStreams
	}
	if ct != nil {
		caps |= capPQ
	}
	keys, chain, err := x.deriveSession(x.priv, pub, caps, true)
	if err != nil {
		return nil, err
	}
	if ct != nil {
		secret, err := x.kem.Decapsulate(ct)
		if err != nil {
			return nil, err
		}
		keys = upgrade(chain, secret, x.ek, ct, true, true)
		chain = nil
	}
	w := &wire{credentials: x.credentials, id: h.id, caps: caps, peerCaps: h.caps, mode: x.mode, client: true, keys: keys, chain: chain}
	x.gone = len(h.here) == 1 && h.here[0] == joinMissing
	if caps&capElsewhere != 0 && x.mode == quic && x.join == nil {
		w.spare = h.spare
	}
	return w, nil
}

type response struct {
	pub, ct []byte
	fields  hello
	aead    cipher.AEAD
	wire    *wire
}

// An authenticated peer with an incompatible version gets a response
// with session ID zero. Nothing is allocated in the session table.
func (k *credentials) refusal(mode wireMode, clientPub []byte) *response {
	pub := randomBytes(x25519KeySize)
	r := &response{
		pub:    pub,
		fields: hello{refused: true, versions: []byte{wireVersion, wireVersion}},
		aead:   k.handshakeKey(clientPub, pub, mode == quic),
	}
	if mode == quic {
		r.ct = randomBytes(mlkem.CiphertextSize768)
	}
	return r
}

func (k *credentials) respond(mode wireMode, clientPub, ek []byte, offer hello, id uint32, announced uint64) (*response, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	caps := offer.caps & announced
	if ek != nil {
		caps |= capPQ
	}
	keys, chain, err := k.deriveSession(priv, clientPub, caps, false)
	if err != nil {
		return nil, err
	}
	var ct []byte
	if ek != nil {
		kem, err := mlkem.NewEncapsulationKey768(ek)
		if err != nil {
			return nil, err
		}
		var secret []byte
		secret, ct = kem.Encapsulate()
		keys = upgrade(chain, secret, ek, ct, true, false)
		chain = nil
	}
	pub := priv.PublicKey().Bytes()
	return &response{
		pub: pub, ct: ct,
		fields: hello{id: id, versions: []byte{wireVersion}, caps: announced},
		aead:   k.handshakeKey(clientPub, pub, mode == quic),
		wire:   &wire{credentials: k, id: id, mode: mode, caps: caps, keys: keys, chain: chain},
	}, nil
}

// nativeRequest only allocates persistent state after authenticating the init.
func (k *credentials) nativeRequest(b []byte) (wireMode, []byte, hello, error) {
	mode := raw
	if len(b) < minHello || len(b) > thirdsSize {
		return 0, nil, hello{}, errMalformed
	}
	if be.Uint32(b) != 0 {
		mode = obfuscated
		if hasPrefix(b) {
			mode = tlsPrefix
		}
		b = k.unwrapLong(b)
	}
	if len(b) < minHello || be.Uint32(b) != 0 {
		return 0, nil, hello{}, errMalformed
	}
	b = b[sessionIDSize:] // zero session ID
	pub := b[:x25519KeySize]
	h, err := openHello(k.handshakeKey(pub, nil, false), b[x25519KeySize:], pub, false)
	return mode, pub, h, err
}
