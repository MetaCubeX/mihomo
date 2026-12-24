package nakis

import (
	"errors"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/transport/nakis/internal/nmux"
	"github.com/metacubex/mihomo/transport/nakis/internal/protocol"
)

type puffPacketConn struct {
	st *nmux.Wisp

	mu        sync.Mutex
	closed    bool
	rdl, wdl  time.Time
	active    atomic.Int64
	closeOnce sync.Once
}

func newPuffPacketConn(st *nmux.Wisp) *puffPacketConn {
	pc := &puffPacketConn{st: st}
	pc.active.Store(time.Now().UnixNano())
	return pc
}

func (pc *puffPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		pc.mu.Lock()
		closed, rdl := pc.closed, pc.rdl
		pc.mu.Unlock()
		if closed {
			return 0, nil, net.ErrClosed
		}
		active := time.Unix(0, pc.active.Load())
		deadline := active.Add(uotIdle)
		if !rdl.IsZero() && rdl.Before(deadline) {
			deadline = rdl
		}
		_ = pc.st.SetReadDeadline(deadline)
		rec, err := pc.st.ReadPuff()
		if err != nil {
			pc.mu.Lock()
			closed = pc.closed
			pc.mu.Unlock()
			if closed {
				return 0, nil, net.ErrClosed
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() && time.Since(time.Unix(0, pc.active.Load())) < uotIdle {
				if !rdl.IsZero() && !time.Now().Before(rdl) {
					return 0, nil, os.ErrDeadlineExceeded
				}
				continue
			}
			return 0, nil, err
		}
		pc.active.Store(time.Now().UnixNano())
		host, port, data, err := protocol.UnpackPuff(rec)
		if err != nil || port == 0 {
			continue
		}
		n := copy(p, data)
		return n, addrOf(host, port), nil
	}
}

func (pc *puffPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	pc.mu.Lock()
	closed := pc.closed
	pc.mu.Unlock()
	if closed {
		return 0, net.ErrClosed
	}
	host, port, err := hostPortOf(addr)
	if err != nil {
		return 0, err
	}
	if port == 0 {
		return len(p), nil
	}
	rec, err := protocol.PackPuff(host, port, p)
	if err != nil || len(rec) > nmux.MaxPuff {
		return len(p), nil
	}
	if err := pc.st.WritePuff(rec); err != nil {
		return 0, err
	}
	pc.active.Store(time.Now().UnixNano())
	return len(p), nil
}

func (pc *puffPacketConn) Close() error {
	pc.closeOnce.Do(func() {
		pc.mu.Lock()
		pc.closed = true
		pc.mu.Unlock()
		_ = pc.st.Abort()
	})
	return nil
}

func (pc *puffPacketConn) LocalAddr() net.Addr  { return pc.st.LocalAddr() }
func (pc *puffPacketConn) RemoteAddr() net.Addr { return pc.st.RemoteAddr() }

func (pc *puffPacketConn) SetDeadline(t time.Time) error {
	pc.SetReadDeadline(t)
	return pc.SetWriteDeadline(t)
}

func (pc *puffPacketConn) SetReadDeadline(t time.Time) error {
	pc.mu.Lock()
	pc.rdl = t
	pc.mu.Unlock()
	return nil
}

func (pc *puffPacketConn) SetWriteDeadline(t time.Time) error {
	pc.mu.Lock()
	pc.wdl = t
	pc.mu.Unlock()
	return pc.st.SetWriteDeadline(t)
}
