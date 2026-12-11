package enc

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

const (
	helloLen = 32 + 8 + 16 + 32
	replyLen = 32 + 32
	maxFrame = 64 << 10
	window   = 2 * time.Minute
)

var (
	ErrAuth  = errors.New("enc: authentication failed")
	ErrStale = errors.New("enc: timestamp outside the window")
	ErrDup   = errors.New("enc: replayed hello")
)

type Server struct {
	psk []byte

	mu    sync.Mutex
	seen  map[[16]byte]time.Time
	sweep time.Time
}

type Client struct {
	psk []byte
}

func NewServer(psk []byte) (*Server, error) {
	if len(psk) != 16 {
		return nil, errors.New("enc: psk wants 16 bytes")
	}
	return &Server{psk: append([]byte(nil), psk...), seen: map[[16]byte]time.Time{}}, nil
}

func NewClient(psk []byte) (*Client, error) {
	if len(psk) != 16 {
		return nil, errors.New("enc: psk wants 16 bytes")
	}
	return &Client{psk: append([]byte(nil), psk...)}, nil
}

func ServerFor(uuid []byte) (*Server, error)  { return NewServer(uuid) }
func ClientFor(uuid []byte) (*Client, error)  { return NewClient(uuid) }

func (s *Server) accept(nonce [16]byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.seen == nil {
		s.seen = map[[16]byte]time.Time{}
	}
	now := time.Now()
	if now.After(s.sweep) {
		for k, t := range s.seen {
			if now.Sub(t) > 2*window {
				delete(s.seen, k)
			}
		}
		s.sweep = now.Add(30 * time.Second)
	}
	if _, dup := s.seen[nonce]; dup {
		return false
	}
	s.seen[nonce] = now
	return true
}

func mac(psk []byte, label string, parts ...[]byte) []byte {
	h := hmac.New(sha256.New, psk)
	h.Write([]byte(label))
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

func keys(shared, psk, clientPub, serverPub []byte) (send, recv []byte, err error) {
	info := append(append([]byte("nakis/enc/1 keys"), clientPub...), serverPub...)
	raw, err := hkdf.Key(sha256.New, shared, psk, string(info), 64)
	if err != nil {
		return nil, nil, err
	}
	return raw[:32], raw[32:], nil
}

func gcmOf(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func (c *Client) Handshake(conn net.Conn) (*Conn, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	hello := make([]byte, helloLen)
	copy(hello, priv.PublicKey().Bytes())
	binary.BigEndian.PutUint64(hello[32:40], uint64(time.Now().UnixNano()))
	if _, err := rand.Read(hello[40:56]); err != nil {
		return nil, err
	}
	copy(hello[56:], mac(c.psk, "nakis/enc/1 client", hello[:56]))
	if _, err := conn.Write(hello); err != nil {
		return nil, err
	}
	reply := make([]byte, replyLen)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return nil, err
	}
	want := mac(c.psk, "nakis/enc/1 server", hello[:32], reply[:32], hello[32:40])
	if !hmac.Equal(want, reply[32:]) {
		return nil, ErrAuth
	}
	peer, err := ecdh.X25519().NewPublicKey(reply[:32])
	if err != nil {
		return nil, ErrAuth
	}
	shared, err := priv.ECDH(peer)
	if err != nil {
		return nil, ErrAuth
	}
	send, recv, err := keys(shared, c.psk, hello[:32], reply[:32])
	if err != nil {
		return nil, err
	}
	return newConn(conn, send, recv)
}

func (s *Server) Handshake(conn net.Conn) (*Conn, error) {
	hello := make([]byte, helloLen)
	if _, err := io.ReadFull(conn, hello); err != nil {
		return nil, err
	}
	if !hmac.Equal(mac(s.psk, "nakis/enc/1 client", hello[:56]), hello[56:]) {
		return nil, ErrAuth
	}
	at := time.Unix(0, int64(binary.BigEndian.Uint64(hello[32:40])))
	if d := time.Since(at); d > window || d < -window {
		return nil, ErrStale
	}
	var nonce [16]byte
	copy(nonce[:], hello[40:56])
	if !s.accept(nonce) {
		return nil, ErrDup
	}
	peer, err := ecdh.X25519().NewPublicKey(hello[:32])
	if err != nil {
		return nil, ErrAuth
	}
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	reply := make([]byte, replyLen)
	copy(reply, priv.PublicKey().Bytes())
	copy(reply[32:], mac(s.psk, "nakis/enc/1 server", hello[:32], reply[:32], hello[32:40]))
	if _, err := conn.Write(reply); err != nil {
		return nil, err
	}
	shared, err := priv.ECDH(peer)
	if err != nil {
		return nil, ErrAuth
	}
	send, recv, err := keys(shared, s.psk, hello[:32], reply[:32])
	if err != nil {
		return nil, err
	}
	return newConn(conn, recv, send)
}

type Conn struct {
	net.Conn

	send cipher.AEAD
	recv cipher.AEAD

	wmu sync.Mutex
	rmu sync.Mutex
	buf []byte
	wnonce [12]byte
	rnonce [12]byte
}

func newConn(conn net.Conn, send, recv []byte) (*Conn, error) {
	se, err := gcmOf(send)
	if err != nil {
		return nil, err
	}
	re, err := gcmOf(recv)
	if err != nil {
		return nil, err
	}
	return &Conn{Conn: conn, send: se, recv: re}, nil
}

func (c *Conn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	total := 0
	for len(p) > 0 {
		n := minInt(len(p), maxFrame)
		if _, err := rand.Read(c.wnonce[:]); err != nil {
			return total, err
		}
		ct := c.send.Seal(nil, c.wnonce[:], p[:n], nil)
		var head [4]byte
		binary.BigEndian.PutUint32(head[:], uint32(len(ct)))
		if _, err := c.Conn.Write(head[:]); err != nil {
			return total, err
		}
		if _, err := c.Conn.Write(c.wnonce[:]); err != nil {
			return total, err
		}
		if _, err := c.Conn.Write(ct); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

func (c *Conn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.rmu.Lock()
	defer c.rmu.Unlock()
	for len(c.buf) == 0 {
		var head [4]byte
		if _, err := io.ReadFull(c.Conn, head[:]); err != nil {
			return 0, err
		}
		n := int(binary.BigEndian.Uint32(head[:]))
		if n < c.recv.Overhead() || n > maxFrame+c.recv.Overhead() {
			return 0, ErrAuth
		}
		if _, err := io.ReadFull(c.Conn, c.rnonce[:]); err != nil {
			return 0, err
		}
		ct := make([]byte, n)
		if _, err := io.ReadFull(c.Conn, ct); err != nil {
			return 0, err
		}
		pt, err := c.recv.Open(ct[:0], c.rnonce[:], ct, nil)
		if err != nil {
			return 0, ErrAuth
		}
		c.buf = pt
	}
	n := copy(p, c.buf)
	c.buf = c.buf[n:]
	return n, nil
}

func (c *Conn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
