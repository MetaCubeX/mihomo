package httpht

import (
	"context"
	"io"
	"net"
	"path"
	"sync"
	"time"

	"github.com/metacubex/http"
	rand "github.com/metacubex/randv2"
)

const (
	maxPush   = 256 << 10        // bytes per push
	maxBuffer = 1 << 20          // bytes buffered per direction before writers wait
	pullMin   = 20 * time.Second // a pull ends at random in [min, 2*min)
	idle      = 60 * time.Second // without requests, after which a conn ends
	backlog   = 64
	window    = 16 // pushes in flight at most
)

// Server is an http.Handler and, as a net.Listener, yields the connections
// its requests carry. It is safe for concurrent use.
type Server struct {
	key      []byte
	fallback http.Handler
	mu       sync.Mutex
	conns    map[[16]byte]*serverConn
	accepts  chan net.Conn
	done     chan struct{}
	once     sync.Once
}

// NewServer takes the server public key as configured on clients, and
// the handler of requests that are not httpht's; nil answers them 404.
func NewServer(serverKey string, fallback http.Handler) *Server {
	if fallback == nil {
		fallback = http.NotFoundHandler()
	}
	return &Server{
		key:      deriveKey(serverKey),
		fallback: fallback,
		conns:    make(map[[16]byte]*serverConn),
		accepts:  make(chan net.Conn, backlog),
		done:     make(chan struct{}),
	}
}

func (s *Server) Accept() (net.Conn, error) {
	select {
	case c := <-s.accepts:
		return c, nil
	case <-s.done:
		return nil, net.ErrClosed
	}
}

func (s *Server) Close() error {
	s.once.Do(func() { close(s.done) })
	return nil
}

func (s *Server) Addr() net.Addr { return addr("httpht") }

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	t, ok := parseToken(s.key, path.Base(r.URL.Path))
	if !ok || r.Method != http.MethodPost {
		s.fallback.ServeHTTP(w, r)
		return
	}
	c := s.conn(t.sid, t.seq == 0 || t.kind == kindPush && t.seq < window, r.RemoteAddr)
	if c == nil {
		http.NotFound(w, r)
		return
	}
	c.idle.Reset(idle)
	defer c.idle.Reset(idle)
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Type", "application/octet-stream")
	if t.kind == kindPull {
		if !c.pull(w, r.Context(), t.seq) {
			http.NotFound(w, r)
		}
		return
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, maxPush+1))
	if err != nil || len(b) > maxPush || !c.push(r.Context(), t.seq, b) {
		w.WriteHeader(http.StatusBadRequest)
	}
}

// conn returns the connection sid names, starting it if it is new and
// the request may be among the first to arrive: the first pull, or any
// push within the window, as pushes race each other. A new connection is
// from remote, the address of the request that starts it.
func (s *Server) conn(sid [16]byte, first bool, remote string) *serverConn {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c := s.conns[sid]; c != nil || !first {
		return c
	}
	c := &serverConn{
		s:        s,
		sid:      sid,
		remote:   addr(remote),
		early:    make(map[uint32][]byte),
		readable: make(chan struct{}, 1),
		drained:  make(chan struct{}, 1),
		pullable: make(chan struct{}, 1),
		writable: make(chan struct{}, 1),
		done:     make(chan struct{}),
	}
	select {
	case s.accepts <- c:
	default:
		return nil // backlog full
	}
	s.conns[sid] = c
	c.idle = time.AfterFunc(idle, func() { c.Close() })
	return c
}

// serverConn is the server end of one carried connection.
type serverConn struct {
	s      *Server
	sid    [16]byte
	remote addr

	mu     sync.Mutex
	up     []byte            // upstream bytes in order, not yet read
	early  map[uint32][]byte // pushes ahead of next
	next   uint32            // seq of the next push in order
	down   []byte            // downstream bytes not yet pulled
	spare  []byte
	pulls  uint32 // seq of the newest pull, plus one
	closed bool

	readable, drained  chan struct{} // up gained or lost bytes
	pullable, writable chan struct{} // down gained or lost bytes, or pulls moved on
	done               chan struct{}
	idle               *time.Timer
}

func notify(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

// push adds the bytes of push seq, waiting while too much is unread.
func (c *serverConn) push(ctx context.Context, seq uint32, b []byte) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for len(c.up) >= maxBuffer && !c.closed {
		c.mu.Unlock()
		select {
		case <-c.drained:
		case <-c.done:
		case <-ctx.Done():
		}
		c.mu.Lock()
		if ctx.Err() != nil {
			return false
		}
	}
	if c.closed || seq-c.next >= window { // closed, a repeat, or far ahead
		return false
	}
	c.early[seq] = b
	for b, ok := c.early[c.next]; ok; b, ok = c.early[c.next] {
		delete(c.early, c.next)
		c.up = append(c.up, b...)
		c.next++
	}
	notify(c.readable)
	return true
}

// pull streams the downstream until the pull is superseded, its time is
// up or the client goes away. It ends only between writes, so that no
// byte is lost unless the response itself breaks, which ends the conn.
// Pulls only move forward: a repeated or late one is refused.
func (c *serverConn) pull(w http.ResponseWriter, ctx context.Context, seq uint32) bool {
	c.mu.Lock()
	if seq < c.pulls {
		c.mu.Unlock()
		return false
	}
	c.pulls = seq + 1
	c.mu.Unlock()
	notify(c.pullable) // wake the pull this one replaces
	w.WriteHeader(http.StatusOK)
	rc := http.NewResponseController(w)
	rc.Flush()
	end := time.NewTimer(pullMin + rand.N(pullMin))
	defer end.Stop()
	for {
		c.mu.Lock()
		if c.pulls != seq+1 || c.closed {
			c.mu.Unlock()
			notify(c.pullable) // pass the wakeup on to the newer pull
			return true
		}
		b := c.down
		if len(b) > 0 {
			c.down, c.spare = c.spare[:0], nil
		}
		c.mu.Unlock()
		if len(b) > 0 {
			notify(c.writable)
			_, err := w.Write(b)
			if err == nil {
				err = rc.Flush()
			}
			if err != nil {
				c.Close()
				return true
			}
			c.mu.Lock()
			c.spare = b
			c.mu.Unlock()
			continue
		}
		select {
		case <-c.pullable:
		case <-end.C:
			return true
		case <-ctx.Done():
			return true
		case <-c.done:
			return true
		}
	}
}

func (c *serverConn) Read(p []byte) (int, error) {
	for {
		c.mu.Lock()
		if len(c.up) > 0 {
			n := copy(p, c.up)
			if c.up = c.up[n:]; len(c.up) == 0 {
				c.up = c.up[:0:0]
			}
			c.mu.Unlock()
			notify(c.drained)
			return n, nil
		}
		closed := c.closed
		c.mu.Unlock()
		if closed {
			return 0, io.EOF
		}
		select {
		case <-c.readable:
		case <-c.done:
		}
	}
}

func (c *serverConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	for len(c.down) >= maxBuffer && !c.closed {
		c.mu.Unlock()
		select {
		case <-c.writable:
		case <-c.done:
		}
		c.mu.Lock()
	}
	if c.closed {
		c.mu.Unlock()
		return 0, net.ErrClosed
	}
	c.down = append(c.down, p...)
	c.mu.Unlock()
	notify(c.pullable)
	return len(p), nil
}

func (c *serverConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.closed {
		c.closed = true
		close(c.done)
		c.idle.Stop()
		c.s.mu.Lock()
		delete(c.s.conns, c.sid)
		c.s.mu.Unlock()
	}
	return nil
}

func (c *serverConn) LocalAddr() net.Addr                { return addr("httpht") }
func (c *serverConn) RemoteAddr() net.Addr               { return c.remote }
func (c *serverConn) SetDeadline(t time.Time) error      { return nil }
func (c *serverConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *serverConn) SetWriteDeadline(t time.Time) error { return nil }

type addr string

func (a addr) Network() string { return "httpht" }
func (a addr) String() string  { return string(a) }
