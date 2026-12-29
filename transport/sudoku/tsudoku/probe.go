package tsudoku

import (
	"bytes"
	"errors"
	"io"
	"log"
	"net"
	"sync"
	"time"
)

// A connection that fails the handshake is handed to the fallback with
// every byte it sent, so that a probe only ever talks to the fallback. The
// handshake fails at the first byte outside the ASCII alphabet, which
// takes TLS at its first byte and HTTP at the end of its request line;
// otherwise once the hello fails to verify, the sender pauses for
// probeIdle, probeMax passes or maxProbe bytes arrive. A client sends its
// hello at once, so one that sends nothing for probeFirst is a probe
// waiting for the server to speak first, as for SMTP: the fallback speaks.
const (
	probeFirst = time.Second
	probeIdle  = 3 * time.Second
	probeMax   = 30 * time.Second
	maxProbe   = 16 << 10
)

var errProbe = errors.New("sudoku: handshake too long")

var quiet = log.New(io.Discard, "", 0)

// probe records what a connection sends until the handshake is decided.
type probe struct {
	net.Conn
	sent    []byte
	start   time.Time
	decided bool
}

func (p *probe) Read(b []byte) (int, error) {
	if p.decided {
		return p.Conn.Read(b)
	}
	if len(p.sent) >= maxProbe {
		return 0, errProbe
	}
	t := time.Now().Add(probeIdle)
	if len(p.sent) == 0 {
		t = p.start.Add(probeFirst)
	}
	if end := p.start.Add(probeMax); end.Before(t) {
		t = end
	}
	p.SetReadDeadline(t)
	if n := maxProbe - len(p.sent); len(b) > n {
		b = b[:n]
	}
	n, err := p.Conn.Read(b)
	p.sent = append(p.sent, b[:n]...)
	return n, err
}

// pass ends recording once the handshake has succeeded.
func (p *probe) pass() {
	p.decided, p.sent = true, nil
	p.SetReadDeadline(time.Time{})
}

var methods = [][]byte{[]byte("GET "), []byte("POST "), []byte("HEAD "), []byte("PUT "),
	[]byte("DELETE "), []byte("OPTIONS "), []byte("PATCH ")}

func isHTTP(b []byte) bool {
	for _, m := range methods {
		if bytes.HasPrefix(b, m) {
			return true
		}
	}
	return false
}

// replayed is a connection whose first bytes were already read.
type replayed struct {
	net.Conn
	r io.Reader
}

func (c *replayed) Read(b []byte) (int, error) { return c.r.Read(b) }

// conns is a net.Listener of the connections sent to it.
type conns struct {
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
}

func newConns() *conns { return &conns{ch: make(chan net.Conn), done: make(chan struct{})} }

func (l *conns) send(c net.Conn) {
	select {
	case l.ch <- c:
	case <-l.done:
		c.Close()
	}
}

func (l *conns) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *conns) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *conns) Addr() net.Addr { return &net.TCPAddr{} }
