package tsubasa

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"sync"
	"sync/atomic"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/hkdf"
)

const (
	wireVersion              = 2
	capPQ             uint64 = 1 << 0
	capStream         uint64 = 1 << 3
	capDatagram       uint64 = 1 << 4
	capWideTally      uint64 = 1 << 7
	capBrief          uint64 = 1 << 8
	capBack           uint64 = 1 << 12
	capShort          uint64 = 1 << 15
	capTwoKeys        uint64 = 1 << 16
	capAlong          uint64 = 1 << 17
	capWaits          uint64 = 1 << 18
	capDatagramPacket uint64 = 1 << 19
	capProbed         uint64 = 1 << 21
	capElsewhere      uint64 = 1 << 22
	capThirds         uint64 = 1 << 24
	capShortReport    uint64 = 1 << 25
	capCredit         uint64 = 1 << 28

	capabilities = capPQ | capStream | capDatagram | capWideTally | capBrief | capShort |
		capTwoKeys | capWaits | capDatagramPacket | capProbed | capElsewhere | capThirds | capShortReport | capCredit

	sessionIDSize    = 4
	packetNumberBits = 56
	shortNumberBits  = 24
	phaseFlag        = 0x80

	phaseBit    uint64 = phaseFlag << packetNumberBits
	numberLimit uint64 = 1 << packetNumberBits

	wireHeaderSize      = sessionIDSize + 1 + packetNumberBits/8
	shortWireHeaderSize = sessionIDSize + 1 + shortNumberBits/8

	gcmNonceSize       = 12
	gcmTagSize         = 16
	minSealedSize      = 1 + gcmTagSize // at least a frame type
	tlsApplicationData = 0x17
	tlsPrefixSize      = 1 + 2 + 2 // record type, legacy version, length
	obfsNonceSize      = 12
	longPrefixSize     = tlsPrefixSize + obfsNonceSize
)

var be = binary.BigEndian

func (c Config) capabilities() uint64 {
	caps := capabilities
	if c.FEC {
		caps |= capAlong
	}
	// Only a QUIC client opts out of Back. On other transports it
	// tells the peer that link keepalives also keep the streams alive.
	if c.Look != "quic" || c.Rests {
		caps |= capBack
	}
	return caps
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

func randomID() uint32 {
	for {
		if id := be.Uint32(randomBytes(4)); id != 0 {
			return id
		}
	}
}

func expand(secret []byte, label string, size int, context ...[]byte) []byte {
	info := []byte(label)
	for _, v := range context {
		info = append(info, v...)
	}
	key := make([]byte, size)
	if _, err := io.ReadFull(hkdf.Expand(sha256.New, secret, info), key); err != nil {
		panic(err)
	}
	return key
}

func block(key []byte) cipher.Block {
	c, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	return c
}

func gcm(key []byte) cipher.AEAD {
	c, err := cipher.NewGCM(block(key))
	if err != nil {
		panic(err)
	}
	return c
}

// All password-dependent, reusable state. The client constructs this lazily,
// since a provider may contain many unused endpoints.
type credentials struct {
	name     string
	refuse   string
	memory   pathMemory
	psk      []byte
	mask     cipher.Block
	quicMask cipher.Block
	quicID   cipher.Block
}

// Provider health checks can start hundreds of clients at once. Each
// Argon2id derivation needs 64 MiB, so bound concurrent work across clients.
var derivations = make(chan struct{}, 2)

func derive(password string) *credentials {
	k, _ := deriveContext(context.Background(), password)
	return k
}

func deriveContext(ctx context.Context, password string) (*credentials, error) {
	select {
	case derivations <- struct{}{}:
		defer func() { <-derivations }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	key := argon2.IDKey([]byte(password), []byte("tsubasa-psk-v1\x00\x00"), 3, 64*1024, 4, 32)
	hash := sha256.Sum256(append([]byte("tsubasa-obfs-v1\x00"), key...))
	return &credentials{
		psk:      key,
		mask:     block(hash[:]),
		quicMask: block(expand(key, "tsubasa quic data hp v1", 16)),
		quicID:   block(expand(key, "tsubasa quic data cid v1", 16)),
	}, nil
}

// Sequence numbers belong to the key phase and path ID, not the socket.
// Replacing a path must never reset its counter or its replay window.
type keyPair struct {
	tx, rx cipher.AEAD
	phase  uint64
	seq    [maxPaths]atomic.Uint64

	// A link migration proof shares the listener's replay window.
	receiveMu sync.Mutex
	window    [maxPaths]*replayWindow
}

func trafficKeys(secret, context []byte, pq, client bool) *keyPair {
	label := " v0|"
	var phase uint64
	if pq {
		label = " pq v1|"
		phase = phaseBit
	}
	up := gcm(expand(secret, "tsubasa key c2s"+label, 32, context))
	down := gcm(expand(secret, "tsubasa key s2c"+label, 32, context))
	if client {
		return &keyPair{tx: up, rx: down, phase: phase}
	}
	return &keyPair{tx: down, rx: up, phase: phase}
}

// deriveSession binds both ephemeral shares, the version and the negotiated
// capabilities to the post-quantum exchange (wire v2 sections 3.5, 6, 8.1).
func (k *credentials) deriveSession(priv *ecdh.PrivateKey, peer []byte, caps uint64, client bool) (*keyPair, []byte, error) {
	pub, err := ecdh.X25519().NewPublicKey(peer)
	if err != nil {
		return nil, nil, err
	}
	dh, err := priv.ECDH(pub)
	if err != nil {
		return nil, nil, err
	}
	prk := hkdf.Extract(sha256.New, dh, k.psk)
	a, b := priv.PublicKey().Bytes(), peer
	if !client {
		a, b = b, a
	}
	transcript := append(append(append(make([]byte, 0, 2*x25519KeySize+1+helloCapsSize), a...), b...), wireVersion)
	keys := trafficKeys(prk, transcript, false, client)
	if caps&capPQ == 0 {
		return keys, nil, nil
	}
	transcript = binary.LittleEndian.AppendUint64(transcript, caps)
	return keys, expand(prk, "tsubasa chain v1|", 32, transcript), nil
}

func upgrade(chain, secret, ek, ct []byte, hybrid, client bool) *keyPair {
	h := sha256.New()
	if hybrid {
		h.Write([]byte("tsubasa-hybrid-v1|"))
	}
	h.Write(ek)
	h.Write(ct)
	return trafficKeys(hkdf.Extract(sha256.New, secret, chain), h.Sum(nil), true, client)
}

const windowSize = 8192

// Keep a circular bitmap per active path. Advancing the window must happen
// only after authentication, including at a truncated packet number wrap.
type replayWindow struct {
	next uint64
	seen [windowSize / 64]uint64
}

func nearest(low, expected uint64, bits uint) uint64 {
	period := uint64(1) << bits
	n := expected&^(period-1) | low
	if n+period/2 < expected {
		return n + period
	}
	if n > expected+period/2 && n >= period {
		return n - period
	}
	return n
}

func (w *replayWindow) accept(n uint64) bool {
	if n >= numberLimit || n+windowSize < w.next {
		return false
	}
	if n >= w.next {
		if n-w.next >= windowSize {
			w.seen = [windowSize / 64]uint64{}
		} else {
			for i := w.next; i <= n; {
				pos := i % windowSize
				if i%64 == 0 && n-i >= 63 {
					w.seen[pos/64] = 0
					i += 64
				} else {
					w.seen[pos/64] &^= 1 << (i % 64)
					i++
				}
			}
		}
		w.next = n + 1
	}
	slot := &w.seen[n%windowSize/64]
	mask := uint64(1) << (n % 64)
	if *slot&mask != 0 {
		return false
	}
	*slot |= mask
	return true
}

type wireMode byte

const (
	raw wireMode = iota
	obfuscated
	tlsPrefix
	quic
)

func (c Config) mode() wireMode {
	switch {
	case c.Look == "quic":
		return quic
	case !c.Obfs:
		return raw
	case c.ObfsPrefix == "tls":
		return tlsPrefix
	default:
		return obfuscated
	}
}

func prefix(b []byte) {
	b[0] = tlsApplicationData
	be.PutUint16(b[1:], tlsLegacyVersion)
	be.PutUint16(b[3:], uint16(len(b)-tlsPrefixSize))
}

func hasPrefix(b []byte) bool {
	return len(b) >= tlsPrefixSize && b[0] == tlsApplicationData &&
		be.Uint16(b[1:]) == tlsLegacyVersion && int(be.Uint16(b[3:])) == len(b)-tlsPrefixSize
}

// Before short headers are negotiated the entire datagram is wrapped. The
// receiver always skips the 5-byte prefix, regardless of the sender's choice.
func (k *credentials) wrapLong(mode wireMode, p []byte) []byte {
	if mode != obfuscated && mode != tlsPrefix {
		return p
	}
	b := make([]byte, len(p)+longPrefixSize)
	if _, err := rand.Read(b[:longPrefixSize]); err != nil {
		panic(err)
	}
	if mode == tlsPrefix {
		prefix(b)
	}
	k.cryptLong(b[longPrefixSize:], p, b[tlsPrefixSize:longPrefixSize])
	return b
}

func (k *credentials) cryptLong(dst, src, nonce []byte) {
	var counter [aes.BlockSize]byte
	copy(counter[:], nonce)
	cipher.NewCTR(k.mask, counter[:]).XORKeyStream(dst, src)
}

func (k *credentials) unwrapLong(b []byte) []byte {
	if len(b) < longPrefixSize {
		return nil
	}
	p := make([]byte, len(b)-longPrefixSize)
	k.cryptLong(p, b[longPrefixSize:], b[tlsPrefixSize:longPrefixSize])
	return p
}

func (k *credentials) connectionID(sid uint32, path byte) [quicCIDSize]byte {
	return k.flowID(sid, path, nil)
}

func (k *credentials) flowID(sid uint32, path byte, flow []byte) [quicCIDSize]byte {
	var input, result [aes.BlockSize]byte
	be.PutUint32(input[:], sid)
	input[sessionIDSize] = path
	if len(flow) == quicFlowSize {
		input[sessionIDSize+1] = 1
		copy(input[sessionIDSize+2:], flow)
	}
	k.quicID.Encrypt(result[:], input[:])
	var id [quicCIDSize]byte
	n := copy(id[:], flow)
	copy(id[n:], result[:])
	return id
}

type wire struct {
	*credentials
	id       uint32
	caps     uint64
	peerCaps uint64
	spare    []uint16
	client   bool
	mode     wireMode
	keys     *keyPair
	chain    []byte
}

func (w *wire) headerLen() int {
	if w.caps&capShort != 0 {
		return shortWireHeaderSize
	}
	return wireHeaderSize
}

// Path measurements count the sealed packet without the outer prefix.
func (w *wire) sealedOverhead() int {
	return w.headerLen() + gcmTagSize
}

func (w *wire) overhead() int {
	return w.prefixSize() + w.sealedOverhead()
}

func (w *wire) prefixSize() int {
	switch w.mode {
	case quic:
		if w.client {
			return quicClientHeaderSize
		}
		return 1
	case tlsPrefix, obfuscated:
		if w.caps&capShort == 0 {
			return longPrefixSize
		}
		if w.mode == tlsPrefix {
			return tlsPrefixSize
		}
	}
	return 0
}

func (k *credentials) maskHeader(mode wireMode, dst, header, sample []byte) byte {
	var buf [aes.BlockSize]byte
	if mode == quic {
		k.quicMask.Encrypt(buf[:], sample[:aes.BlockSize])
	} else {
		copy(buf[:], sample[:obfsNonceSize])
		k.mask.Encrypt(buf[:], buf[:])
	}
	for i, v := range header {
		dst[i] = v ^ buf[i]
	}
	return buf[len(header)]
}

var errKeyExhausted = errors.New("tsubasa: key exhausted")

func (w *wire) seal(frame []byte) ([]byte, error) {
	return w.sealOn(nil, 0, frame)
}

func (w *wire) sealOn(dst []byte, path byte, frame []byte) ([]byte, error) {
	if path >= maxPaths {
		return nil, errMalformed
	}
	seq := w.keys.seq[path].Add(1) - 1
	if seq >= numberLimit {
		return nil, errKeyExhausted
	}
	counter := w.keys.phase | uint64(path)<<packetNumberBits | seq
	var nonce [gcmNonceSize]byte
	be.PutUint64(nonce[len(nonce)-8:], counter)
	h := w.headerLen()
	skip := w.prefixSize()
	long := h == wireHeaderSize && (w.mode == obfuscated || w.mode == tlsPrefix)
	if long {
		skip = 0
	}
	size := skip + h + len(frame) + gcmTagSize
	if cap(dst) < size {
		dst = make([]byte, size)
	}
	b := dst[:size]
	header := b[skip : skip+h]
	be.PutUint32(header, w.id)
	header[sessionIDSize] = byte(counter >> packetNumberBits)
	number := header[sessionIDSize+1:]
	copy(number, nonce[len(nonce)-len(number):])
	body := w.keys.tx.Seal(b[skip+h:skip+h], nonce[:], frame, header)
	if long {
		return w.wrapLong(w.mode, b), nil
	}
	switch w.mode {
	case quic:
		b[0] = quicFixedBit | w.maskHeader(quic, header, header, body)&quicShortProtected
		if w.client {
			cid := w.connectionID(w.id, path)
			copy(b[1:quicClientHeaderSize], cid[:])
		}
	case obfuscated, tlsPrefix:
		if skip != 0 {
			prefix(b)
		}
		w.maskHeader(w.mode, header, header, body)
	}
	return b, nil
}

// open consumes one UDP payload. Plaintext is only returned for a fresh
// authenticated packet. The bool indicates a new high watermark on its path.
func (w *wire) open(b []byte) ([]byte, byte, uint64, bool) {
	p, path, n, fresh := w.openInto(nil, b)
	return p[:len(p):len(p)], path, n, fresh
}

// Leave the ciphertext intact: the listener may need to try another
// identity or the session may still be draining its previous link.
func (w *wire) openInto(dst, b []byte) ([]byte, byte, uint64, bool) {
	h := w.headerLen()
	var hdr [wireHeaderSize]byte
	header := hdr[:h]
	var cid []byte
	switch w.mode {
	case quic:
		if !w.client && earlyQUIC(b) {
			b = b[earlyHeader:]
			break
		}
		if len(b) < 1 || b[0]&quicHeaderMask != quicFixedBit {
			return nil, 0, 0, false
		}
		b = b[1:]
		if !w.client {
			if len(b) < quicCIDSize {
				return nil, 0, 0, false
			}
			cid, b = b[:quicCIDSize], b[quicCIDSize:]
		}
	case obfuscated, tlsPrefix:
		if h == wireHeaderSize {
			b = w.unwrapLong(b)
		} else if hasPrefix(b) {
			b = b[tlsPrefixSize:]
		}
	}
	if len(b) < h+minSealedSize {
		return nil, 0, 0, false
	}
	if w.mode == quic || (h == shortWireHeaderSize && w.mode != raw) {
		w.maskHeader(w.mode, header, b[:h], b[h:])
	} else {
		copy(header, b)
	}
	flags := header[sessionIDSize]
	if be.Uint32(header) != w.id || uint64(flags&phaseFlag)<<packetNumberBits != w.keys.phase {
		return nil, 0, 0, false
	}
	path := flags &^ phaseFlag
	if path >= maxPaths {
		return nil, 0, 0, false
	}
	if cid != nil {
		want := w.connectionID(w.id, path)
		flow := w.flowID(w.id, path, cid[:quicFlowSize])
		if subtle.ConstantTimeCompare(cid, want[:])|subtle.ConstantTimeCompare(cid, flow[:]) != 1 {
			return nil, 0, 0, false
		}
	}
	w.keys.receiveMu.Lock()
	defer w.keys.receiveMu.Unlock()
	window := w.keys.window[path]
	if window == nil {
		window = &replayWindow{}
	}
	n := be.Uint64(hdr[sessionIDSize:]) & (numberLimit - 1)
	if h == shortWireHeaderSize {
		n = nearest(n>>(packetNumberBits-shortNumberBits), window.next, shortNumberBits)
	}
	if n >= numberLimit {
		return nil, 0, 0, false
	}
	var nonce [gcmNonceSize]byte
	be.PutUint64(nonce[len(nonce)-8:], uint64(flags)<<packetNumberBits|n)
	// Stream FEC may split a packet in two. Round large allocations to a
	// pair of blocks, keeping the extra space below one eighth of the size.
	// Only stream frames retained by the inbox keep the spare capacity.
	const alignment = 2 * repairAlignment
	if size := len(b) - h - gcmTagSize; cap(dst) < size && size >= 8*alignment {
		dst = make([]byte, 0, (size+alignment-1)&^(alignment-1))
	}
	p, err := w.keys.rx.Open(dst[:0], nonce[:], b[h:], header)
	fresh := n >= window.next
	if err != nil || !window.accept(n) {
		return nil, 0, 0, false
	}
	w.keys.window[path] = window
	return p, path, n, fresh
}
