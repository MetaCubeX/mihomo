package seal

import (
	"crypto/cipher"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

type codec struct {
	raw   net.Conn
	k0    [32]byte
	dir   bool
	epoch uint64
	ready bool
	aead  cipher.AEAD
	base  [12]byte
	seq   uint64
	emask [epochSize]byte
	smask [seqSize]byte
	buf   []byte
	pt    []byte
	err   error
}

type sender struct {
	codec
	mu sync.Mutex
}

type receiver struct {
	codec
	mu      sync.Mutex
	pending []byte
}

type Conn struct {
	sender   *sender
	receiver *receiver
	raw      net.Conn
	closed   atomic.Bool
	once     sync.Once
	closeErr error
}

func newAEAD(key [32]byte) (cipher.AEAD, error) {
	return chacha20poly1305.New(key[:])
}

func newCodec(raw net.Conn, k0 [32]byte, dir bool) codec {
	return codec{raw: raw, k0: k0, dir: dir, emask: epochMask(k0, dir)}
}

func newConn(raw net.Conn, k0 [32]byte, client bool) *Conn {
	s := &sender{codec: newCodec(raw, k0, client)}
	r := &receiver{codec: newCodec(raw, k0, !client)}
	return &Conn{sender: s, receiver: r, raw: raw}
}

func makeNonce(base [12]byte, seq uint64) [12]byte {
	var nonce [12]byte
	copy(nonce[:], base[:])
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], seq)
	for i := 0; i < 8; i++ {
		nonce[4+i] ^= b[i]
	}
	return nonce
}

func makeAAD(epoch, seq uint64) [aadSize]byte {
	var aad [aadSize]byte
	aad[0] = aadTag
	binary.BigEndian.PutUint64(aad[1:1+epochSize], epoch)
	binary.BigEndian.PutUint64(aad[1+epochSize:], seq)
	return aad
}

func writeAll(w io.Writer, src []byte) error {
	for len(src) > 0 {
		n, err := w.Write(src)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		src = src[n:]
	}
	return nil
}

func (c *codec) setEpoch(epoch uint64) error {
	if c.ready && c.epoch == epoch {
		return nil
	}
	key, base := deriveDataMaterial(c.k0, c.dir, epoch)
	aead, err := newAEAD(key)
	if err != nil {
		return err
	}
	c.aead, c.base, c.epoch, c.ready = aead, base, epoch, true
	c.smask = seqMask(c.k0, c.dir, epoch)
	return nil
}

func (c *codec) encode(epoch, seq uint64, p []byte) ([]byte, error) {
	if len(p) == 0 {
		return nil, fmt.Errorf("%w: empty packet", ErrProtocol)
	}
	if len(p) > maxPlain {
		return nil, fmt.Errorf("%w: payload %d", ErrTooLarge, len(p))
	}
	padLen := randomPadLen(maxDataPad)
	overhead := c.aead.Overhead()
	plainLen := 1 + len(p) + padLen
	frameLen := frameHeaderSize + plainLen + overhead
	if frameLen > 0xffff {
		return nil, fmt.Errorf("%w: frame %d", ErrTooLarge, frameLen)
	}
	if cap(c.pt) < plainLen {
		c.pt = make([]byte, plainLen)
	} else {
		c.pt = c.pt[:plainLen]
	}
	c.pt[0] = byte(padLen)
	copy(c.pt[1:], p)
	fillRandom(c.pt[1+len(p):])

	need := 2 + frameLen
	if cap(c.buf) < need {
		c.buf = make([]byte, need)
	} else {
		c.buf = c.buf[:need]
	}
	binary.BigEndian.PutUint16(c.buf[:2], uint16(frameLen))
	var eh [epochSize]byte
	binary.BigEndian.PutUint64(eh[:], epoch)
	xorInto(eh[:], c.emask[:])
	copy(c.buf[2:2+epochSize], eh[:])
	var sh [seqSize]byte
	binary.BigEndian.PutUint64(sh[:], seq)
	xorInto(sh[:], c.smask[:])
	copy(c.buf[2+epochSize:2+frameHeaderSize], sh[:])
	nonce := makeNonce(c.base, seq)
	aad := makeAAD(epoch, seq)
	sealed := c.aead.Seal(c.buf[:2+frameHeaderSize], nonce[:], c.pt, aad[:])
	return sealed, nil
}

func (s *sender) writePacket(p []byte) error {
	if s.err != nil {
		return s.err
	}
	if s.seq == math.MaxUint64 {
		return ErrSequence
	}
	epoch := epochOf(timeNow())
	if err := s.setEpoch(epoch); err != nil {
		return err
	}
	frame, err := s.encode(epoch, s.seq, p)
	if err != nil {
		return err
	}
	if err := writeAll(s.raw, frame); err != nil {
		s.err = err
		return err
	}
	s.seq++
	return nil
}

func (c *codec) decode(frame []byte) ([]byte, error) {
	if len(frame) < minFrameLen || len(frame) > maxFrameLen {
		return nil, fmt.Errorf("%w: frame length %d", ErrProtocol, len(frame))
	}
	xorInto(frame[:epochSize], c.emask[:])
	epoch := binary.BigEndian.Uint64(frame[:epochSize])
	now := epochOf(timeNow())
	if !epochWithin(epoch, now) {
		return nil, fmt.Errorf("%w: epoch %d now %d", ErrClock, epoch, now)
	}
	if c.ready && epoch < c.epoch {
		return nil, fmt.Errorf("%w: epoch went backwards %d < %d", ErrProtocol, epoch, c.epoch)
	}
	if err := c.setEpoch(epoch); err != nil {
		return nil, err
	}
	xorInto(frame[epochSize:frameHeaderSize], c.smask[:])
	seq := binary.BigEndian.Uint64(frame[epochSize:frameHeaderSize])
	if seq != c.seq {
		return nil, fmt.Errorf("%w: got %d want %d", ErrSequence, seq, c.seq)
	}
	nonce := makeNonce(c.base, seq)
	aad := makeAAD(epoch, seq)
	ciphertext := frame[frameHeaderSize:]
	plain, err := c.aead.Open(c.pt[:0], nonce[:], ciphertext, aad[:])
	if err != nil {
		return nil, ErrAuth
	}
	c.pt = plain[:0]
	if len(plain) < 2 {
		return nil, fmt.Errorf("%w: short plaintext %d", ErrProtocol, len(plain))
	}
	padLen := int(plain[0])
	if padLen > maxDataPad || padLen > len(plain)-1 {
		return nil, fmt.Errorf("%w: padding %d in %d", ErrProtocol, padLen, len(plain))
	}
	payload := plain[1 : len(plain)-padLen]
	if len(payload) == 0 {
		return nil, fmt.Errorf("%w: empty payload", ErrProtocol)
	}
	c.seq++
	return payload, nil
}

func (r *receiver) fill() error {
	if r.err != nil {
		return r.err
	}
	var hdr [2]byte
	if _, err := io.ReadFull(r.raw, hdr[:]); err != nil {
		r.err = err
		return err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n < minFrameLen || n > maxFrameLen {
		r.err = fmt.Errorf("%w: frame length %d", ErrProtocol, n)
		return r.err
	}
	if cap(r.buf) < n {
		r.buf = make([]byte, n)
	} else {
		r.buf = r.buf[:n]
	}
	if _, err := io.ReadFull(r.raw, r.buf); err != nil {
		r.err = err
		return err
	}
	plain, err := r.decode(r.buf)
	if err != nil {
		r.err = err
		return err
	}
	r.pending = plain
	return nil
}

func (c *Conn) Read(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	if len(p) == 0 {
		return 0, nil
	}
	r := c.receiver
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.pending) == 0 {
		if err := r.fill(); err != nil {
			return 0, err
		}
	}
	n := copy(p, r.pending)
	r.pending = r.pending[n:]
	return n, nil
}

func (c *Conn) Write(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	if len(p) == 0 {
		return 0, nil
	}
	c.sender.mu.Lock()
	defer c.sender.mu.Unlock()
	done := 0
	for len(p) > 0 {
		n := min(len(p), maxPlain)
		if err := c.sender.writePacket(p[:n]); err != nil {
			return done, err
		}
		done += n
		p = p[n:]
	}
	return done, nil
}

func (c *Conn) Close() error {
	c.once.Do(func() {
		c.closed.Store(true)
		c.closeErr = c.raw.Close()
	})
	return c.closeErr
}

func (c *Conn) LocalAddr() net.Addr  { return c.raw.LocalAddr() }
func (c *Conn) RemoteAddr() net.Addr { return c.raw.RemoteAddr() }

func (c *Conn) SetDeadline(t time.Time) error {
	return c.raw.SetDeadline(t)
}

func (c *Conn) SetReadDeadline(t time.Time) error {
	return c.raw.SetReadDeadline(t)
}

func (c *Conn) SetWriteDeadline(t time.Time) error {
	return c.raw.SetWriteDeadline(t)
}
