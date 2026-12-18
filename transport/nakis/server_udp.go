package nakis

import (
	"bufio"
	"errors"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/transport/nakis/internal/nmux"
	"github.com/metacubex/mihomo/transport/nakis/internal/protocol"
)

type serverUoTPacketConn struct {
	st   *nmux.Stream
	br   *bufio.Reader
	idle time.Duration

	rmu sync.Mutex
	wmu sync.Mutex

	mu        sync.Mutex
	buf       []byte
	closed    bool
	rdl, wdl  time.Time
	active    atomic.Int64
	closeOnce sync.Once
}

func newServerUoTPacketConn(st *nmux.Stream, idle time.Duration) *serverUoTPacketConn {
	if idle <= 0 {
		idle = uotIdle
	}
	pc := &serverUoTPacketConn{st: st, br: bufio.NewReaderSize(st, 32<<10), idle: idle, buf: make([]byte, 66000)}
	pc.active.Store(time.Now().UnixNano())
	return pc
}

func (pc *serverUoTPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	pc.rmu.Lock()
	defer pc.rmu.Unlock()
	buf := pc.buf
	for {
		pc.mu.Lock()
		closed := pc.closed
		rdl := pc.rdl
		pc.mu.Unlock()
		if closed {
			return 0, nil, net.ErrClosed
		}
		active := time.Unix(0, pc.active.Load())
		deadline := active.Add(pc.idle)
		if !rdl.IsZero() && rdl.Before(deadline) {
			deadline = rdl
		}
		_ = pc.st.SetReadDeadline(deadline)
		host, port, data, err := protocol.ReadUDPRecord(pc.br, buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() && time.Since(time.Unix(0, pc.active.Load())) < pc.idle {
				if !rdl.IsZero() && !time.Now().Before(rdl) {
					return 0, nil, os.ErrDeadlineExceeded
				}
				continue
			}
			return 0, nil, err
		}
		pc.active.Store(time.Now().UnixNano())
		n := copy(p, data)
		return n, addrOf(host, port), nil
	}
}

func (pc *serverUoTPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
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
	rec, err := protocol.EncodeUDPRecord(host, port, p)
	if err != nil {
		return 0, err
	}
	pc.wmu.Lock()
	_, err = pc.st.Write(rec)
	pc.wmu.Unlock()
	if err != nil {
		return 0, err
	}
	pc.active.Store(time.Now().UnixNano())
	return len(p), nil
}

func (pc *serverUoTPacketConn) Close() error {
	var err error
	pc.closeOnce.Do(func() {
		pc.mu.Lock()
		pc.closed = true
		pc.mu.Unlock()
		err = pc.st.Close()
	})
	return err
}

func (pc *serverUoTPacketConn) LocalAddr() net.Addr  { return pc.st.LocalAddr() }
func (pc *serverUoTPacketConn) RemoteAddr() net.Addr { return pc.st.RemoteAddr() }

func (pc *serverUoTPacketConn) SetDeadline(t time.Time) error {
	_ = pc.SetReadDeadline(t)
	return pc.SetWriteDeadline(t)
}

func (pc *serverUoTPacketConn) SetReadDeadline(t time.Time) error {
	pc.mu.Lock()
	pc.rdl = t
	pc.mu.Unlock()
	return nil
}

func (pc *serverUoTPacketConn) SetWriteDeadline(t time.Time) error {
	pc.mu.Lock()
	pc.wdl = t
	pc.mu.Unlock()
	return pc.st.SetWriteDeadline(t)
}
