package nakis

import (
	"net"
	"sync"
	"time"

	"github.com/metacubex/mihomo/transport/nakis/internal/protocol"
)

type cozyConn struct {
	net.Conn
	mu      sync.Mutex
	started bool
	closed  bool
}

func newCozyConn(c net.Conn) *cozyConn { return &cozyConn{Conn: c} }

func (c *cozyConn) beginLocked() error {
	if c.started {
		return nil
	}
	if _, err := c.Conn.Write([]byte{protocol.Cozy}); err != nil {
		return err
	}
	c.started = true
	return nil
}

func (c *cozyConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return 0, net.ErrClosed
	}
	if err := c.beginLocked(); err != nil {
		return 0, err
	}
	return c.Conn.Write(p)
}

func (c *cozyConn) CloseWrite() error {
	c.mu.Lock()
	err := c.beginLocked()
	c.mu.Unlock()
	if err != nil {
		return err
	}
	if h, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return h.CloseWrite()
	}
	return c.Conn.Close()
}

func (c *cozyConn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	if !c.started {
		_, _ = c.Conn.Write(protocol.OopsBytes(0, "connect failed"))
		c.started = true
	}
	c.mu.Unlock()
	return c.Conn.Close()
}

func (c *cozyConn) SetDeadline(t time.Time) error      { return c.Conn.SetDeadline(t) }
func (c *cozyConn) SetReadDeadline(t time.Time) error  { return c.Conn.SetReadDeadline(t) }
func (c *cozyConn) SetWriteDeadline(t time.Time) error { return c.Conn.SetWriteDeadline(t) }
