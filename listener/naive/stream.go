package naive

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/common/httputils"

	"github.com/metacubex/http"
)

type streamConn struct {
	httputils.NetAddr
	io.ReadCloser
	writer     http.ResponseWriter
	controller *http.ResponseController
	writeMu    sync.Mutex
	closed     atomic.Bool
}

func (c *streamConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	n, err := c.writer.Write(p)
	if err == nil {
		err = c.controller.Flush()
	}
	return n, err
}

func (c *streamConn) Close() error {
	if c.closed.Swap(true) {
		return nil
	}
	return c.ReadCloser.Close()
}

// Wait for the last Write and Flush before ServeHTTP returns.
func (c *streamConn) closeWrapper() {
	_ = c.Close()
	if !c.writeMu.TryLock() {
		_ = c.controller.SetWriteDeadline(time.Now())
		c.writeMu.Lock()
	}
	c.writeMu.Unlock()
}

func (c *streamConn) SetReadDeadline(t time.Time) error {
	if c.closed.Load() {
		return net.ErrClosed
	}
	return c.controller.SetReadDeadline(t)
}

func (c *streamConn) SetWriteDeadline(t time.Time) error {
	if c.closed.Load() {
		return net.ErrClosed
	}
	return c.controller.SetWriteDeadline(t)
}

func (c *streamConn) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}
