package session

import (
	"net"
	"sync"

	"github.com/metacubex/mihomo/transport/sudoku/tsudoku/sudoku"
)

// writeChunk bounds how much plaintext one encode pass takes, and with it
// the encode buffer of a connection. A write of one chunk at most is
// blurred with random padding: such writes are the ones whose length shows
// on the wire, while TCP cuts longer, bulk ones into segments anyway, so
// they stay free of the cost.
const writeChunk = 32 << 10

// Conn is an established session: a net.Conn whose payload travels through
// the packed codec. Read and Write may run concurrently with each other.
type Conn struct {
	net.Conn
	// OnHello, if set before the first Read on a client's Conn, is called
	// with the outcome of verifying the server hello, which the first Read
	// awaits: an error if the server did not answer as one that took the
	// client's hello.
	OnHello func(error)

	enc *sudoku.PackedEncoder
	dec *sudoku.PackedDecoder

	wmu sync.Mutex
	out []byte // encode buffer; holds the client hello until it is sent

	hello func() error // client: verifies the server hello on first Read
	in    []byte       // raw bytes read along with the handshake
	part  [5]byte      // raw partial group
	have  int
	extra []byte // decoded bytes a short Read could not take
}

func newConn(c net.Conn, enc *sudoku.PackedEncoder) *Conn {
	return &Conn{Conn: c, enc: enc}
}

func (c *Conn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	n := 0
	for {
		k := min(len(p)-n, writeChunk)
		if k == len(p) {
			c.out = c.enc.AppendBlurred(c.out, p)
		} else {
			c.out = c.enc.Append(c.out, p[n:n+k])
		}
		if len(c.out) > 0 {
			if _, err := c.Conn.Write(c.out); err != nil {
				return n, err
			}
		}
		c.out = c.out[:0]
		if n += k; n == len(p) {
			return n, nil
		}
	}
}

func (c *Conn) Read(p []byte) (int, error) {
	if c.hello != nil {
		err := c.hello()
		c.hello = nil
		if c.OnHello != nil {
			c.OnHello(err)
		}
		if err != nil {
			return 0, err
		}
	}
	if len(c.extra) > 0 {
		n := copy(p, c.extra)
		c.extra = c.extra[n:]
		return n, nil
	}
	if len(p) < 64 { // too short to decode into: go through a scratch buffer
		var b [64]byte
		n, err := c.Read(b[:])
		k := copy(p, b[:n])
		c.extra = append(c.extra[:0], b[k:n]...)
		return k, err
	}
	for {
		// Decode in place: the carried partial group first, then raw input.
		h := copy(p, c.part[:c.have])
		var n int
		var err error
		if len(c.in) > 0 {
			n = copy(p[h:], c.in)
			c.in = c.in[n:]
		} else {
			n, err = c.Conn.Read(p[h:])
		}
		whole := (h + n) / 5 * 5
		m, derr := c.dec.Decode(p, p[:whole])
		if derr != nil {
			return m, derr
		}
		c.have = copy(c.part[:], p[whole:h+n])
		if m > 0 || err != nil {
			return m, err
		}
	}
}
