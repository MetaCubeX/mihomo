package vision

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/buf"

	"github.com/gofrs/uuid/v5"
	"github.com/metacubex/tls"
	utls "github.com/metacubex/utls"
)

type wireConn struct {
	net.Conn
	mu       sync.Mutex
	written  []byte
	headroom int
	left     int
}

func (c *wireConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.written = append(c.written, p...)
	c.mu.Unlock()
	if c.headroom > 0 {
		frame := make([]byte, 4+len(p))
		binary.BigEndian.PutUint32(frame, uint32(len(p)))
		copy(frame[4:], p)
		_, err := c.Conn.Write(frame)
		return len(p), err
	}
	return c.Conn.Write(p)
}

func (c *wireConn) WriteBuffer(buffer *buf.Buffer) error {
	defer buffer.Release()
	if c.headroom > 0 {
		c.mu.Lock()
		c.written = append(c.written, buffer.Bytes()...)
		c.mu.Unlock()
		size := buffer.Len()
		binary.BigEndian.PutUint32(buffer.ExtendHeader(4), uint32(size))
		buffer.Extend(16)
		_, err := c.Conn.Write(buffer.To(4 + size))
		return err
	}
	_, err := c.Write(buffer.Bytes())
	return err
}

func (c *wireConn) Read(p []byte) (int, error) {
	if c.headroom == 0 {
		return c.Conn.Read(p)
	}
	if c.left == 0 {
		var header [4]byte
		if _, err := io.ReadFull(c.Conn, header[:]); err != nil {
			return 0, err
		}
		c.left = int(binary.BigEndian.Uint32(header[:]))
	}
	if len(p) > c.left {
		p = p[:c.left]
	}
	n, err := c.Conn.Read(p)
	c.left -= n
	return n, err
}

func (c *wireConn) ReadBuffer(buffer *buf.Buffer) error {
	_, err := buffer.ReadOnceFrom(readerOnly{c})
	return err
}

type readerOnly struct{ io.Reader }

func (c *wireConn) FrontHeadroom() int { return c.headroom }

func (c *wireConn) RearHeadroom() int { return c.headroom * 4 }

func (c *wireConn) mark() {
	c.mu.Lock()
	c.written = nil
	c.mu.Unlock()
}

func (c *wireConn) sent() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte{}, c.written...)
}

type visionPair struct {
	client, server         *Conn
	clientWire, serverWire *wireConn
}

var directCert = newDirectCert()

func newDirectCert() tls.Certificate {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"t"}}
	der, _ := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func record(kind byte, body []byte) []byte {
	header := []byte{kind, 3, 3, 0, 0}
	binary.BigEndian.PutUint16(header[3:], uint16(len(body)))
	return append(header, body...)
}

func newVisionPair(t *testing.T, listener net.Listener, headroom int) *visionPair {
	raw, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	raw.(*net.TCPConn).SetLinger(0)
	accepted.(*net.TCPConn).SetLinger(0)
	t.Cleanup(func() { raw.Close(); accepted.Close() })
	p := &visionPair{clientWire: &wireConn{Conn: raw, headroom: headroom}, serverWire: &wireConn{Conn: accepted, headroom: headroom}}
	serverTLS := tls.Server(p.serverWire, &tls.Config{Certificates: []tls.Certificate{directCert}, MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true})
	clientTLS := utls.UClient(p.clientWire, &utls.Config{InsecureSkipVerify: true, ServerName: "t"}, utls.HelloChrome_Auto)
	done := make(chan error, 1)
	go func() { done <- serverTLS.Handshake() }()
	if err = clientTLS.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	id := uuid.Must(uuid.NewV4())
	if p.client, err = NewConn(clientTLS, clientTLS, id); err != nil {
		t.Fatal(err)
	}
	if p.server, err = NewConn(serverTLS, serverTLS, id); err != nil {
		t.Fatal(err)
	}
	hello := make([]byte, 300)
	hello[0] = tlsHandshakeTypeClientHello
	exchange(t, p.client, p.server, record(0x16, hello))
	hello = make([]byte, 118)
	hello[0], hello[38] = tlsHandshakeTypeServerHello, 32
	binary.BigEndian.PutUint16(hello[71:], 0x1301)
	copy(hello[90:], tls13SupportedVersions)
	exchange(t, p.server, p.client, record(0x16, hello))
	return p
}

func exchange(t *testing.T, from, to *Conn, data []byte) {
	if _, err := from.Write(data); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(to, make([]byte, len(data))); err != nil {
		t.Fatal(err)
	}
}

func sendDirect(t *testing.T, from *Conn, content, raw []byte) {
	buffer := buf.NewSize(from.FrontHeadroom() + len(content) + from.RearHeadroom())
	buffer.Resize(from.FrontHeadroom(), 0)
	buf.Must(buf.Error(buffer.Write(content)))
	ApplyPadding(buffer, commandPaddingDirect, &from.writeOnceUserUUID, true)
	if err := from.ExtendedWriter.WriteBuffer(buffer); err != nil {
		t.Fatal(err)
	}
	if _, err := from.netConn.Write(raw); err != nil {
		t.Fatal(err)
	}
	time.Sleep(3 * time.Millisecond)
}

func TestDirectReadIgnoresRawAlertByte(t *testing.T) {
	listener, _ := net.Listen("tcp", "127.0.0.1:0")
	defer listener.Close()
	for _, download := range []bool{true, false} {
		for _, size := range []int{600, 4096} {
			for _, first := range []byte{0x14, 0x15, 0x16, 0x17, 0x80} {
				t.Run(fmt.Sprintf("download=%v/content=%d/first=%#x", download, size, first), func(t *testing.T) {
					p := newVisionPair(t, listener, 0)
					from, to, wire := p.client, p.server, p.serverWire
					if download {
						from, to, wire = p.server, p.client, p.clientWire
					}
					data := record(0x17, bytes.Repeat([]byte{0x99}, 8000))
					data[size] = first
					wire.mark()
					sendDirect(t, from, data[:size], data[size:])
					to.SetReadDeadline(time.Now().Add(2 * time.Second))
					got := make([]byte, len(data))
					if n, err := io.ReadFull(to, got); err != nil {
						t.Fatalf("read %d of %d: %v", n, len(data), err)
					}
					if !bytes.Equal(got, data) {
						t.Fatal("data changed")
					}
					if sent := wire.sent(); len(sent) > 0 {
						t.Fatalf("reader wrote %d bytes to the raw connection: % x", len(sent), sent)
					}
				})
			}
		}
	}
}

func TestDirectWriteNeverStartsWithAlertByte(t *testing.T) {
	listener, _ := net.Listen("tcp", "127.0.0.1:0")
	defer listener.Close()
	for _, headroom := range []int{0, 4} {
		for _, chunk := range []int{0, 1360, 5000, 9000} {
			for _, first := range []byte{0x15, 0x42} {
				t.Run(fmt.Sprintf("headroom=%d/chunk=%d/first=%#x", headroom, chunk, first), func(t *testing.T) {
					p := newVisionPair(t, listener, headroom)
					body := make([]byte, 16401)
					rand.Read(body)
					data := append(record(0x17, body), record(0x17, body[:9000])...)
					data = append(data, record(0x17, body[:300])...)
					cut := chunk
					if chunk == 0 || chunk > xrayBufSize {
						cut = xrayBufSize / 2
					}
					data[cut] = first
					spy := &rawSpy{wireConn: p.clientWire}
					p.client.netConn = spy
					go func() {
						for rest := data; len(rest) > 0; {
							n := len(rest)
							if chunk > 0 && n > chunk {
								n = chunk
							}
							front := p.client.FrontHeadroom() + 8
							buffer := buf.NewSize(front + n + p.client.RearHeadroom() + 64)
							buffer.Resize(front, 0)
							buf.Must(buf.Error(buffer.Write(rest[:n])))
							if p.client.WriteBuffer(buffer) != nil {
								return
							}
							rest = rest[n:]
						}
					}()
					p.server.SetReadDeadline(time.Now().Add(2 * time.Second))
					got := make([]byte, len(data))
					if n, err := io.ReadFull(p.server, got); err != nil {
						t.Fatalf("read %d of %d: %v", n, len(data), err)
					}
					if !bytes.Equal(got, data) {
						t.Fatal("data changed")
					}
					if first, ok := spy.first(); !ok || first == 0x15 {
						t.Fatalf("raw stream started=%v first byte %#x", ok, first)
					}
				})
			}
		}
	}
}

type rawSpy struct {
	*wireConn
	head []byte
}

func (s *rawSpy) note(p []byte) {
	s.mu.Lock()
	if len(s.head) == 0 && len(p) > 0 {
		s.head = append(s.head, p[0])
	}
	s.mu.Unlock()
}

func (s *rawSpy) Write(p []byte) (int, error) {
	s.note(p)
	return s.wireConn.Write(p)
}

func (s *rawSpy) WriteBuffer(buffer *buf.Buffer) error {
	s.note(buffer.Bytes())
	return s.wireConn.WriteBuffer(buffer)
}

func (s *rawSpy) first() (byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.head) == 0 {
		return 0, false
	}
	return s.head[0], true
}
