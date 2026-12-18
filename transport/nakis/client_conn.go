package nakis

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/metacubex/mihomo/transport/nakis/internal/nmux"
	"github.com/metacubex/mihomo/transport/nakis/internal/protocol"
)

const (
	replayMaxBuf   = 64 << 10
	replayMaxTimes = 2
)

type replayConn struct {
	client *Client
	ctx    context.Context
	cancel context.CancelFunc
	addr   []byte

	wmu sync.Mutex
	mu  sync.Mutex

	cur        *nmux.Stream
	card       *carrier
	started    bool
	replayable bool
	answered   bool
	writeDone  bool
	closed     bool
	buf        []byte
	replays    int
	rdl        time.Time
	wdl        time.Time
}

func newReplayConn(client *Client, ctx context.Context, cancel context.CancelFunc, addr []byte, st *nmux.Stream, car *carrier) *replayConn {
	return &replayConn{client: client, ctx: ctx, cancel: cancel, addr: addr, cur: st, card: car}
}

func (c *replayConn) Read(p []byte) (int, error) {
	for {
		c.mu.Lock()
		s := c.cur
		done := c.answered
		c.mu.Unlock()
		if s == nil {
			return 0, net.ErrClosed
		}
		if !done {
			cr := &countReader{r: s}
			err := protocol.ReadReply(cr)
			if err != nil {
				var mew *protocol.MewError
				if errors.As(err, &mew) {
					c.mu.Lock()
					c.answered = true
					c.buf = nil
					c.mu.Unlock()
					return 0, err
				}
				if cr.n == 0 && c.replay(s, err) {
					continue
				}
				return 0, err
			}
			c.mu.Lock()
			c.answered = true
			c.buf = nil
			c.mu.Unlock()
		}
		n, err := s.Read(p)
		if n > 0 {
			return n, err
		}
		if err != nil {
			if !c.isAnswered() && c.replay(s, err) {
				continue
			}
			return 0, err
		}
		return 0, nil
	}
}

type countReader struct {
	r io.Reader
	n int
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

func (c *replayConn) isAnswered() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.answered
}

func (c *replayConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, net.ErrClosed
	}
	if !c.started {
		c.started = true
		if len(p) >= 2 && p[0] == 0x16 && p[1] == 0x03 {
			c.replayable = true
		}
	}
	if c.replayable && !c.answered {
		if len(c.buf)+len(p) <= replayMaxBuf {
			c.buf = append(c.buf, p...)
		} else {
			c.replayable = false
			c.buf = nil
		}
	}
	s := c.cur
	if s == nil {
		c.mu.Unlock()
		return 0, net.ErrClosed
	}
	if err := c.ctx.Err(); err != nil {
		c.mu.Unlock()
		return 0, err
	}
	c.mu.Unlock()
	n, err := s.Write(p)
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	if err != nil {
		if c.retryLocked(s, err) {
			return len(p), nil
		}
		return n, err
	}
	return n, nil
}

func (c *replayConn) replay(failed *nmux.Stream, cause error) bool {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	return c.retryLocked(failed, cause)
}

func (c *replayConn) retryLocked(failed *nmux.Stream, cause error) bool {
	c.mu.Lock()
	if c.closed || c.answered || !c.replayable || c.replays >= replayMaxTimes {
		c.mu.Unlock()
		return false
	}
	if c.cur != failed {
		c.mu.Unlock()
		return true
	}
	card := c.card
	if card != nil && card.alive() && card.sess.Err() == nil && !errors.Is(cause, io.EOF) && !errors.Is(cause, net.ErrClosed) && !errors.Is(cause, nmux.ErrClosed) {
		c.mu.Unlock()
		return false
	}
	data := append([]byte(nil), c.buf...)
	writeDone := c.writeDone
	rdl, wdl := c.rdl, c.wdl
	c.mu.Unlock()
	if err := c.ctx.Err(); err != nil {
		return false
	}
	ns, nc, err := c.client.openStream(c.ctx, nmux.KindStream, c.addr)
	if err != nil {
		return false
	}
	if !rdl.IsZero() {
		_ = ns.SetReadDeadline(rdl)
	}
	if !wdl.IsZero() {
		_ = ns.SetWriteDeadline(wdl)
	}
	if len(data) > 0 {
		n, err := ns.Write(data)
		if err != nil || n != len(data) {
			_ = ns.Abort()
			return false
		}
	}
	if err := c.ctx.Err(); err != nil {
		_ = ns.Abort()
		return false
	}
	if writeDone {
		_ = ns.CloseWrite()
	}
	_ = failed.Abort()
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		_ = ns.Abort()
		return false
	}
	c.cur = ns
	c.card = nc
	c.replays++
	c.mu.Unlock()
	return true
}

func (c *replayConn) CloseWrite() error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	c.mu.Lock()
	c.writeDone = true
	s := c.cur
	c.mu.Unlock()
	if s == nil {
		return nil
	}
	if err := s.CloseWrite(); err != nil {
		if c.retryLocked(s, err) {
			c.mu.Lock()
			s2 := c.cur
			c.mu.Unlock()
			if s2 != nil {
				return s2.CloseWrite()
			}
		}
		return err
	}
	return nil
}

func (c *replayConn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	s := c.cur
	c.mu.Unlock()
	if c.cancel != nil {
		c.cancel()
	}
	c.client.untrack(c)
	if s != nil {
		return s.Close()
	}
	return nil
}

func (c *replayConn) Abort() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	s := c.cur
	c.mu.Unlock()
	if c.cancel != nil {
		c.cancel()
	}
	c.client.untrack(c)
	if s != nil {
		return s.Abort()
	}
	return nil
}

func (c *replayConn) LocalAddr() net.Addr {
	c.mu.Lock()
	s := c.cur
	c.mu.Unlock()
	if s == nil {
		return nil
	}
	return s.LocalAddr()
}

func (c *replayConn) RemoteAddr() net.Addr {
	c.mu.Lock()
	s := c.cur
	c.mu.Unlock()
	if s == nil {
		return nil
	}
	return s.RemoteAddr()
}

func (c *replayConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.rdl, c.wdl = t, t
	s := c.cur
	c.mu.Unlock()
	if s == nil {
		return nil
	}
	return s.SetDeadline(t)
}

func (c *replayConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.rdl = t
	s := c.cur
	c.mu.Unlock()
	if s == nil {
		return nil
	}
	return s.SetReadDeadline(t)
}

func (c *replayConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.wdl = t
	s := c.cur
	c.mu.Unlock()
	if s == nil {
		return nil
	}
	return s.SetWriteDeadline(t)
}
