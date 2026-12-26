package runtime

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
	k    *Kitten
	ctx  context.Context
	addr []byte

	wmu sync.Mutex
	mu  sync.Mutex
	rmu sync.Mutex

	cur        *nmux.Wisp
	card       *carrier
	started    bool
	replayable bool
	answered   bool
	replyErr   error
	writeDone  bool
	closed     bool
	buf        []byte
	replays    int
	rdl        time.Time
	wdl        time.Time
}

func newReplayConn(k *Kitten, ctx context.Context, addr []byte, st *nmux.Wisp, c *carrier) *replayConn {
	return &replayConn{k: k, ctx: ctx, addr: addr, cur: st, card: c}
}

func (c *replayConn) readReply(s *nmux.Wisp) (int, error) {
	cr := &countReader{r: s}
	err := protocol.ReadMew(cr)
	if err != nil {
		var mew *protocol.MewError
		if errors.As(err, &mew) {
			c.mu.Lock()
			c.answered = true
			c.replyErr = err
			c.buf = nil
			c.mu.Unlock()
		}
		return cr.n, err
	}
	c.mu.Lock()
	c.answered = true
	c.replyErr = nil
	c.buf = nil
	c.mu.Unlock()
	return cr.n, nil
}

func (c *replayConn) WaitReply() error {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	for {
		c.mu.Lock()
		s := c.cur
		done := c.answered
		replyErr := c.replyErr
		c.mu.Unlock()
		if s == nil {
			return net.ErrClosed
		}
		if done {
			return replyErr
		}
		n, err := c.readReply(s)
		if err == nil {
			return nil
		}
		var mew *protocol.MewError
		if errors.As(err, &mew) {
			return err
		}
		if n == 0 && c.replay(s, err) {
			continue
		}
		return err
	}
}

func (c *replayConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	for {
		c.mu.Lock()
		s := c.cur
		done := c.answered
		replyErr := c.replyErr
		c.mu.Unlock()
		if s == nil {
			return 0, net.ErrClosed
		}
		if done {
			if replyErr != nil {
				return 0, replyErr
			}
		} else {
			n, err := c.readReply(s)
			if err != nil {
				var mew *protocol.MewError
				if errors.As(err, &mew) {
					return 0, err
				}
				if n == 0 && c.replay(s, err) {
					continue
				}
				return 0, err
			}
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
	if c.writeDone {
		c.mu.Unlock()
		return 0, io.ErrClosedPipe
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

func (c *replayConn) replay(failed *nmux.Wisp, cause error) bool {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	return c.retryLocked(failed, cause)
}

func (c *replayConn) retryLocked(failed *nmux.Wisp, cause error) bool {
	c.mu.Lock()
	if c.closed || c.answered || c.replays >= replayMaxTimes || (c.started && !c.replayable) {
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
	ns, nc, err := c.k.openWisp(c.ctx, nmux.KindFlow, c.addr)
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
		if err := ns.CloseWrite(); err != nil {
			_ = ns.Abort()
			return false
		}
	}
	if nc == nil || !nc.alive() || nc.sess.Err() != nil {
		_ = ns.Abort()
		return false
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
	c.mu.Unlock()
	for {
		c.mu.Lock()
		s, card, closed := c.cur, c.card, c.closed
		c.mu.Unlock()
		if closed {
			return net.ErrClosed
		}
		if s == nil {
			return nil
		}
		err := s.CloseWrite()
		if err == nil && (card == nil || !card.alive() || card.sess.Err() != nil) {
			err = net.ErrClosed
		}
		if err == nil {
			return nil
		}
		if !c.retryLocked(s, err) {
			return err
		}
	}
}

func (c *replayConn) Close() error {
	c.mu.Lock()
	c.closed = true
	s := c.cur
	c.mu.Unlock()
	if s != nil {
		return s.Close()
	}
	return nil
}

func (c *replayConn) Abort() error {
	c.mu.Lock()
	c.closed = true
	s := c.cur
	c.mu.Unlock()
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
