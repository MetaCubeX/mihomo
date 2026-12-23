package httpht

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/http"
	"github.com/metacubex/quic-go"
	"github.com/metacubex/quic-go/http3"
	"github.com/metacubex/tls"
)

const pushers = 4 // pushes in flight per conn

var errStatus = errors.New("httpht: unexpected response")

// Dialer opens connections through the HTTP server or CDN at a URL prefix.
type Dialer struct {
	url string
	key []byte
	hc  *http.Client
}

// NewDialer takes the URL prefix and the server public key; its
// connections share one HTTP client, and over HTTP/2 one TCP connection.
// An https URL means TLS, with the URL's host as SNI and Host. If dial is
// not nil, it connects instead of a plain dial to the URL's host: to a
// CDN's address of choice, say. tc, if not nil, configures TLS.
func NewDialer(url, serverKey string, tc *tls.Config, dial func(ctx context.Context, network, addr string) (net.Conn, error)) *Dialer {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil
	t.MaxIdleConnsPerHost = 2*pushers + 2
	t.TLSClientConfig = tc
	if dial != nil {
		t.DialContext = dial
	}
	return newDialer(url, serverKey, t)
}

// NewH3Dialer is NewDialer over HTTP/3, for an https URL: its connections
// share one QUIC connection. listen, if not nil, returns the socket to
// dial from and the address to reach for the URL's host:port addr.
func NewH3Dialer(url, serverKey string, tc *tls.Config, listen func(ctx context.Context, addr string) (net.PacketConn, net.Addr, error)) *Dialer {
	t := &http3.Transport{TLSClientConfig: tc, QUICConfig: &quic.Config{}}
	if listen != nil {
		t.Dial = func(ctx context.Context, addr string, tc *tls.Config, qc *quic.Config) (*quic.Conn, error) {
			c, ra, err := listen(ctx, addr)
			if err != nil {
				return nil, err
			}
			conn, err := quic.DialEarly(ctx, c, ra, tc, qc)
			if err != nil {
				c.Close()
				return nil, err
			}
			go func() { // quic-go leaves closing c to its owner
				<-conn.Context().Done()
				c.Close()
			}()
			return conn, nil
		}
	}
	return newDialer(url, serverKey, t)
}

func newDialer(url, serverKey string, t http.RoundTripper) *Dialer {
	return &Dialer{url: strings.TrimRight(url, "/") + "/", key: deriveKey(serverKey), hc: &http.Client{Transport: t}}
}

// Dial returns a connection at once; requests go out in the background and
// failures surface on Read and Write.
func (d *Dialer) Dial() (net.Conn, error) {
	c := &clientConn{d: d, acks: make(map[uint32]bool)}
	rand.Read(c.sid[:])
	c.ctx, c.cancel = context.WithCancel(context.Background())
	c.cond.L = &c.mu
	var pw *io.PipeWriter
	c.pr, pw = io.Pipe()
	go c.pullLoop(pw)
	for i := 0; i < pushers; i++ {
		go c.pushLoop()
	}
	return c, nil
}

// clientConn is the client end of one carried connection.
type clientConn struct {
	d      *Dialer
	sid    [16]byte
	ctx    context.Context
	cancel context.CancelFunc
	pr     *io.PipeReader

	mu   sync.Mutex
	cond sync.Cond
	wbuf []byte          // written, not yet pushed
	seq  uint32          // of the next push
	low  uint32          // of the oldest push not yet answered
	acks map[uint32]bool // answered pushes after low
	err  error
}

func (c *clientConn) post(kind byte, seq uint32, body []byte) (*http.Response, error) {
	t := token{sid: c.sid, kind: kind, seq: seq}
	req, err := http.NewRequestWithContext(c.ctx, http.MethodPost, c.d.url+t.encode(c.d.key), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err := c.d.hc.Do(req)
	if err == nil && resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		err = errStatus
	}
	return resp, err
}

// pullLoop keeps one pull open at a time, each taking over where the last
// ended.
func (c *clientConn) pullLoop(pw *io.PipeWriter) {
	for seq := uint32(0); ; seq++ {
		resp, err := c.post(kindPull, seq, nil)
		if err == nil {
			_, err = io.Copy(pw, resp.Body)
			resp.Body.Close()
		}
		if err != nil {
			c.fail(err)
			pw.CloseWithError(err)
			return
		}
	}
}

// pushLoop sends whatever has been written, one push at a time; pushers
// such loops keep that many pushes in flight. No push goes past the
// server's window: should one push be slow, the next ones wait for it.
func (c *clientConn) pushLoop() {
	for {
		c.mu.Lock()
		for (len(c.wbuf) == 0 || c.seq-c.low >= window) && c.err == nil {
			c.cond.Wait()
		}
		if c.err != nil {
			c.mu.Unlock()
			return
		}
		n := min(len(c.wbuf), maxPush)
		body, seq := bytes.Clone(c.wbuf[:n]), c.seq
		c.wbuf = append(c.wbuf[:0], c.wbuf[n:]...)
		c.seq++
		c.cond.Broadcast() // room for writers
		c.mu.Unlock()
		resp, err := c.post(kindPush, seq, body)
		if err != nil {
			c.fail(err)
			return
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		c.answered(seq)
	}
}

func (c *clientConn) answered(seq uint32) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.acks[seq] = true
	for c.acks[c.low] {
		delete(c.acks, c.low)
		c.low++
	}
	c.cond.Broadcast()
}

func (c *clientConn) fail(err error) {
	c.mu.Lock()
	if c.err == nil {
		c.err = err
		c.cancel()
		c.cond.Broadcast()
	}
	c.mu.Unlock()
}

func (c *clientConn) Read(p []byte) (int, error) { return c.pr.Read(p) }

// Write queues p for the pushers, waiting while too much is queued.
func (c *clientConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for len(c.wbuf) >= maxBuffer && c.err == nil {
		c.cond.Wait()
	}
	if c.err != nil {
		return 0, c.err
	}
	c.wbuf = append(c.wbuf, p...)
	c.cond.Broadcast() // pushers and writers share the cond
	return len(p), nil
}

func (c *clientConn) Close() error {
	c.fail(net.ErrClosed)
	c.pr.Close()
	return nil
}

func (c *clientConn) LocalAddr() net.Addr                { return addr("httpht") }
func (c *clientConn) RemoteAddr() net.Addr               { return addr(c.d.url) }
func (c *clientConn) SetDeadline(t time.Time) error      { return nil }
func (c *clientConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *clientConn) SetWriteDeadline(t time.Time) error { return nil }

// Close closes the connections the dialer keeps idle, and over HTTP/3 the
// QUIC connection.
func (d *Dialer) Close() error {
	d.hc.CloseIdleConnections()
	if c, ok := d.hc.Transport.(io.Closer); ok {
		return c.Close()
	}
	return nil
}
