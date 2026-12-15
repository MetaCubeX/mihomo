package tsudoku

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/transport/socks5"
	"github.com/metacubex/mihomo/transport/sudoku/tsudoku/mux"
	"github.com/metacubex/mihomo/transport/tuic/common"

	"github.com/metacubex/quic-go"
	"github.com/metacubex/randv2"
	"github.com/metacubex/tls"
)

// Over native UDP, each UDP association, and each TCP connection of
// DialQUICTCP, is a QUIC stream on the one QUIC connection of a client. A
// stream starts with its kind, as a mux open does: mux.KindStream and the
// target address, then the TCP bytes; or mux.KindDatagram, then messages
// uint16be(len) | message, each a proxy datagram.
const (
	quicIdle    = 30 * time.Second // silence that ends a QUIC connection
	quicPacket  = 1452             // the most quic-go sends: two datagrams either way
	peerIdle    = 2 * quicIdle     // after which a server forgets an address
	dgramQueue  = 64 << 10         // queued bytes beyond which an association drops
	keepMin     = 10 * time.Second // keepalives fall at random in [min, 2*min)
	dialTimeout = 10 * time.Second
	alpn        = "tsudoku"
)

var quicConfig = &quic.Config{
	MaxIdleTimeout:          quicIdle,
	InitialPacketSize:       quicPacket,
	DisablePathMTUDiscovery: true, // a larger packet only takes more datagrams
	MaxIncomingStreams:      1 << 10,
	MaxIncomingUniStreams:   -1,
	EnableDatagrams:         true, // for keepalives
}

// useBBR replaces quic-go's Reno with BBR: on a long path with random
// loss, Reno keeps a small fraction of the bandwidth.
func useBBR(qc *quic.Conn) {
	common.SetCongestionController(qc, "bbr", 0, "standard")
}

var (
	errCert    = errors.New("sudoku: QUIC certificate does not match the session")
	errMessage = errors.New("sudoku: datagram message too long")
)

// The QUIC server of a session presents a self-signed certificate for the
// Ed25519 key seeded by the session secret, which the client checks. So
// TLS authenticates the same ends as the session, with no CA or names.
func certificate(secret []byte) (*tls.Certificate, error) {
	k := ed25519.NewKeyFromSeed(secret)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1)},
		&x509.Certificate{SerialNumber: big.NewInt(1)}, k.Public(), k)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, nil
}

// TLS uses X25519 alone, without the post-quantum share that would spread
// the client's first flight over two packets: the session's own handshake
// is classical anyway.
var curves = []tls.CurveID{tls.X25519}

func (s *udpServer) tlsConfig() *tls.Config {
	return &tls.Config{
		NextProtos:             []string{alpn},
		CurvePreferences:       curves,
		SessionTicketsDisabled: true,
		GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
			u := s.peer(h.Conn.RemoteAddr())
			if u == nil {
				return nil, errCert
			}
			return certificate(u.p.Secret())
		},
	}
}

func (l *udpLink) tlsConfig() *tls.Config {
	return &tls.Config{
		InsecureSkipVerify: true, // verified against the session instead
		NextProtos:         []string{alpn},
		CurvePreferences:   curves,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) != 1 {
				return errCert
			}
			c, err := x509.ParseCertificate(raw[0])
			if err != nil || !ed25519.NewKeyFromSeed(l.p.Secret()).Public().(ed25519.PublicKey).Equal(c.PublicKey) {
				return errCert
			}
			return nil
		},
	}
}

// ServeUDP serves native UDP on pc until pc fails. Datagrams that are
// neither from a known address nor a valid hello get no reply.
func (s *Server) ServeUDP(pc net.PacketConn) error {
	u := newUDPServer(pc, s)
	tr := &quic.Transport{Conn: u}
	ln, err := tr.Listen(u.tlsConfig(), quicConfig)
	if err != nil {
		return err
	}
	defer tr.Close()
	for {
		qc, err := ln.Accept(context.Background())
		if err != nil {
			return err
		}
		p := u.peer(qc.RemoteAddr())
		if p == nil {
			qc.CloseWithError(0, "")
			continue
		}
		useBBR(qc)
		go func(user string) {
			for {
				st, err := qc.AcceptStream(context.Background())
				if err != nil {
					return
				}
				go s.serveQUIC(qc, st, user)
			}
		}(p.user)
	}
}

// serveQUIC serves a stream of a native UDP session as a mux stream.
func (s *Server) serveQUIC(qc *quic.Conn, st *quic.Stream, user string) {
	var kind [1]byte
	if _, err := io.ReadFull(st, kind[:]); err != nil {
		abort(st)
		return
	}
	switch kind[0] {
	case mux.KindStream:
		a, err := socks5.ReadAddr0(st)
		if err != nil {
			abort(st)
			return
		}
		s.HandleTCP(&streamConn{Stream: st, conn: qc}, a, user)
	case mux.KindDatagram:
		s.HandleUDP(newStreamDatagrams(st, qc, nil), user)
	default: // a kind from a later version
		abort(st)
	}
}

func abort(st *quic.Stream) {
	st.CancelRead(0)
	st.CancelWrite(0)
}

// quicConn is the client's QUIC connection and how many streams it
// carries.
type quicConn struct {
	*quic.Conn
	open atomic.Int32
}

// ListenQUICUDP opens a UDP association over native UDP.
func (c *Client) ListenQUICUDP(ctx context.Context) (Datagrams, error) {
	st, qc, err := c.openQUIC(ctx, []byte{mux.KindDatagram})
	if err != nil {
		return nil, err
	}
	return newStreamDatagrams(st, qc.Conn, func() { qc.open.Add(-1) }), nil
}

// DialQUICTCP connects to addr, SOCKS5 encoded, over native UDP (TCP over
// UDP).
func (c *Client) DialQUICTCP(ctx context.Context, addr []byte) (net.Conn, error) {
	st, qc, err := c.openQUIC(ctx, append([]byte{mux.KindStream}, addr...))
	if err != nil {
		return nil, err
	}
	return &streamConn{Stream: st, conn: qc.Conn, closed: func() { qc.open.Add(-1) }}, nil
}

// openQUIC opens a stream that starts with h, on the QUIC connection it
// dials when there is none (live). Like a mux open, it does not wait for
// the server. It waits for the server to allow another stream, though.
func (c *Client) openQUIC(ctx context.Context, h []byte) (*quic.Stream, *quicConn, error) {
	qc, err := c.quicConn(ctx)
	if err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	st, err := qc.OpenStreamSync(ctx)
	if err != nil {
		return nil, nil, err
	}
	if _, err := st.Write(h); err != nil {
		abort(st)
		return nil, nil, err
	}
	qc.open.Add(1)
	return st, qc, nil
}

func (c *Client) quicConn(ctx context.Context) (*quicConn, error) {
	c.quicMu.Lock()
	defer c.quicMu.Unlock()
	if c.closed {
		return nil, errClosed
	}
	if qc := c.quic; qc != nil && qc.Context().Err() == nil {
		return qc, nil
	}
	qc, err := c.dialQUIC(ctx)
	if err == nil {
		c.quic = qc
	}
	return qc, err
}

func (c *Client) dialQUIC(ctx context.Context) (*quicConn, error) {
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	pc, server, err := c.ListenPacket(ctx)
	if err != nil {
		return nil, err
	}
	l, err := newLink(c.hs, pc, server)
	if err != nil {
		pc.Close()
		return nil, err
	}
	tr := &quic.Transport{Conn: l}
	conn, err := tr.Dial(ctx, server, l.tlsConfig(), quicConfig)
	if err != nil {
		tr.Close()
		l.Close()
		return nil, err
	}
	useBBR(conn)
	qc := &quicConn{Conn: conn}
	go qc.keepalive(tr, l)
	return qc, nil
}

// keepalive keeps the connection and the NATs on its path alive while it
// carries streams, at random intervals, and closes the link when the
// connection ends. Without streams, the connection idles out.
func (qc *quicConn) keepalive(tr *quic.Transport, l *udpLink) {
	defer l.Close()
	defer tr.Close()
	for {
		select {
		case <-time.After(keepMin + randv2.N(keepMin)):
		case <-qc.Context().Done():
			return
		}
		if qc.open.Load() > 0 {
			qc.SendDatagram(nil)
		}
	}
}

// streamDatagrams is an association on a QUIC stream.
type streamDatagrams struct {
	st     *quic.Stream
	conn   *quic.Conn
	r      *bufio.Reader
	buf    []byte // the message last read
	wmu    sync.Mutex
	queue  []byte // messages awaiting the writer
	out    []byte // the writer's, swapped with queue
	write  bool   // the writer is running
	werr   error
	closed func()
	once   sync.Once
}

func newStreamDatagrams(st *quic.Stream, conn *quic.Conn, closed func()) *streamDatagrams {
	return &streamDatagrams{st: st, conn: conn, r: bufio.NewReaderSize(st, 4<<10), closed: closed}
}

// ReadDatagram returns the next message; it is valid until the next call.
func (d *streamDatagrams) ReadDatagram() ([]byte, error) {
	h, err := d.r.Peek(2)
	if err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(h))
	d.r.Discard(2)
	if n > mux.MaxDatagram {
		return nil, errMessage
	}
	if cap(d.buf) < n {
		d.buf = make([]byte, n)
	}
	_, err = io.ReadFull(d.r, d.buf[:n])
	return d.buf[:n], err
}

// WriteDatagram queues msg for the stream, or drops it, as UDP would, if
// it is larger than mux.MaxDatagram or the stream is congested. A writer
// goroutine sends what has queued in one stream write: quic-go buffers
// little more than a packet per stream, so writing message by message
// would wait on its send loop for each.
func (d *streamDatagrams) WriteDatagram(msg []byte) error {
	if len(msg) > mux.MaxDatagram {
		return nil
	}
	d.wmu.Lock()
	defer d.wmu.Unlock()
	if d.werr != nil {
		return d.werr
	}
	if len(d.queue) < dgramQueue {
		d.queue = binary.BigEndian.AppendUint16(d.queue, uint16(len(msg)))
		d.queue = append(d.queue, msg...)
	}
	if !d.write {
		d.write = true
		go d.writer()
	}
	return nil
}

func (d *streamDatagrams) writer() {
	d.wmu.Lock()
	defer d.wmu.Unlock()
	for len(d.queue) > 0 && d.werr == nil {
		d.out, d.queue = d.queue, d.out[:0]
		d.wmu.Unlock()
		_, err := d.st.Write(d.out)
		d.wmu.Lock()
		d.werr = err
	}
	d.write = false
}

// Close aborts both directions: a UDP association owes its peer nothing.
func (d *streamDatagrams) Close() error {
	d.once.Do(func() {
		abort(d.st)
		if d.closed != nil {
			d.closed()
		}
	})
	return nil
}

func (d *streamDatagrams) SetReadDeadline(t time.Time) error { return d.st.SetReadDeadline(t) }
func (d *streamDatagrams) LocalAddr() net.Addr               { return d.conn.LocalAddr() }
func (d *streamDatagrams) RemoteAddr() net.Addr              { return d.conn.RemoteAddr() }

// streamConn is a TCP connection on a QUIC stream.
type streamConn struct {
	*quic.Stream
	conn   *quic.Conn
	closed func()
	fin    atomic.Bool
	once   sync.Once
}

// CloseWrite sends end-of-stream; the stream stays readable.
func (c *streamConn) CloseWrite() error {
	c.fin.Store(true)
	return c.Stream.Close()
}

// Close stops reading, and unless CloseWrite came first, resets the stream.
// After end-of-stream, it must not: data not yet acknowledged would be lost.
func (c *streamConn) Close() error {
	c.once.Do(func() {
		c.CancelRead(0) // nothing to do after end-of-stream was read
		if !c.fin.Load() {
			c.CancelWrite(0)
		}
		if c.closed != nil {
			c.closed()
		}
	})
	return nil
}

func (c *streamConn) LocalAddr() net.Addr  { return c.conn.LocalAddr() }
func (c *streamConn) RemoteAddr() net.Addr { return c.conn.RemoteAddr() }
