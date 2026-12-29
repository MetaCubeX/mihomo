// Package tsudoku carries TCP connections and UDP associations over sudoku v2
// sessions, the protocol of https://github.com/SUDOKU-ASCII/tsudoku.
//
// Addresses use the SOCKS5 encoding: a stream's open carries one, and every
// datagram of an association starts with one.
package tsudoku

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"

	"github.com/metacubex/mihomo/transport/sudoku/tsudoku/mux"
	"github.com/metacubex/mihomo/transport/sudoku/tsudoku/session"
)

// Datagrams is one UDP association, carried by a mux datagram stream or a
// QUIC stream. Each datagram is an address followed by the payload.
type Datagrams interface {
	ReadDatagram() ([]byte, error)
	WriteDatagram([]byte) error
	Close() error
}

var errClosed = errors.New("sudoku: client closed")

// Client spreads streams over a small pool of sessions, each dialed when
// first needed, and keeps one QUIC connection for native UDP.
type Client struct {
	hs    *session.Client
	slots []slot
	next  atomic.Uint32

	// Dial connects to the server for a new session.
	Dial func(ctx context.Context) (net.Conn, error)
	// ListenPacket returns a socket for native UDP and the server address
	// to send to.
	ListenPacket func(ctx context.Context) (net.PacketConn, net.Addr, error)

	quicMu sync.Mutex
	quic   *quicConn
	closed bool
}

type slot struct {
	mu   sync.Mutex
	sess *mux.Session
}

// NewClient returns a client that spreads streams over up to conns
// sessions.
func NewClient(hs *session.Client, conns int) *Client {
	if conns < 1 {
		conns = 1
	}
	return &Client{hs: hs, slots: make([]slot, conns)}
}

// DialTCP connects to addr, SOCKS5 encoded, on a stream of a session (TCP
// over TCP). It does not wait for the server.
func (c *Client) DialTCP(ctx context.Context, addr []byte) (net.Conn, error) {
	return c.open(ctx, mux.KindStream, addr)
}

// ListenUDP opens an association on a datagram stream of a session (UDP
// over TCP).
func (c *Client) ListenUDP(ctx context.Context) (Datagrams, error) {
	return c.open(ctx, mux.KindDatagram, nil)
}

// open opens a stream on the next session of the pool. Open never waits for
// the server, so on a live session this costs no round trip.
func (c *Client) open(ctx context.Context, kind byte, a []byte) (*mux.Stream, error) {
	sl := &c.slots[c.next.Add(1)%uint32(len(c.slots))]
	sess, err := c.session(ctx, sl, nil)
	if err != nil {
		return nil, err
	}
	st, err := sess.Open(kind, a)
	if err != nil { // the session ended, or retired, since: replace it once
		if sess, err = c.session(ctx, sl, sess); err == nil {
			st, err = sess.Open(kind, a)
		}
	}
	return st, err
}

// session returns the slot's session, first dialing a new one if there is
// none, or it has ended, or it is old: a session Open failed on.
func (c *Client) session(ctx context.Context, sl *slot, old *mux.Session) (*mux.Session, error) {
	sl.mu.Lock()
	defer sl.mu.Unlock()
	if sl.sess != nil && sl.sess != old {
		select {
		case <-sl.sess.Done():
		default:
			return sl.sess, nil
		}
	}
	conn, err := c.Dial(ctx)
	if err != nil {
		return nil, err
	}
	sc, err := c.hs.Handshake(conn)
	if err != nil {
		conn.Close()
		return nil, err
	}
	sl.sess = mux.Client(sc)
	return sl.sess, nil
}

// Close ends the sessions and the QUIC connection.
func (c *Client) Close() error {
	for i := range c.slots {
		sl := &c.slots[i]
		sl.mu.Lock()
		if sl.sess != nil {
			sl.sess.Close()
			sl.sess = nil
		}
		sl.mu.Unlock()
	}
	c.quicMu.Lock()
	c.closed = true
	if c.quic != nil {
		c.quic.CloseWithError(0, "")
		c.quic = nil
	}
	c.quicMu.Unlock()
	return nil
}
