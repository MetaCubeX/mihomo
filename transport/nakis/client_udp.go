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

const udpTimeout = 5 * time.Minute

func udpIdleFor(cur time.Duration, port int) time.Duration {
	t := udpTimeout
	switch port {
	case 53, 123, 3478:
		t = 10 * time.Second
	case 443:
		t = 30 * time.Second
	}
	if cur > t {
		return cur
	}
	return t
}

type uotPacketConn struct {
	client *Client
	st     *nmux.Stream
	car    *carrier
	br     *bufio.Reader

	rmu sync.Mutex
	wmu sync.Mutex

	mu        sync.Mutex
	buf       []byte
	closed    bool
	rdl, wdl  time.Time
	active    atomic.Int64
	idle      atomic.Int64
	closeOnce sync.Once
}

func newUoTPacketConn(client *Client, st *nmux.Stream, car *carrier) *uotPacketConn {
	pc := &uotPacketConn{client: client, st: st, car: car, br: bufio.NewReaderSize(st, 32<<10), buf: make([]byte, 66000)}
	pc.active.Store(time.Now().UnixNano())
	return pc
}

func (pc *uotPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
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
	now := time.Now()
	pc.active.Store(now.UnixNano())
	cur := time.Duration(pc.idle.Load())
	pc.idle.Store(int64(udpIdleFor(cur, int(port))))
	pc.wmu.Lock()
	_, err = pc.st.Write(rec)
	pc.wmu.Unlock()
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func (pc *uotPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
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
		timeout := time.Duration(pc.idle.Load())
		if timeout <= 0 {
			timeout = udpTimeout
		}
		active := time.Unix(0, pc.active.Load())
		deadline := active.Add(timeout)
		if !rdl.IsZero() && rdl.Before(deadline) {
			deadline = rdl
		}
		_ = pc.st.SetReadDeadline(deadline)
		host, port, data, err := protocol.ReadUDPRecord(pc.br, buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() && time.Since(time.Unix(0, pc.active.Load())) < timeout {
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

func (pc *uotPacketConn) Close() error {
	var err error
	pc.closeOnce.Do(func() {
		pc.mu.Lock()
		pc.closed = true
		pc.mu.Unlock()
		pc.client.untrack(pc)
		err = pc.st.Close()
		pc.client.pool.notify()
	})
	return err
}

func (pc *uotPacketConn) LocalAddr() net.Addr  { return pc.st.LocalAddr() }
func (pc *uotPacketConn) RemoteAddr() net.Addr { return pc.st.RemoteAddr() }

func (pc *uotPacketConn) SetDeadline(t time.Time) error {
	_ = pc.SetReadDeadline(t)
	return pc.SetWriteDeadline(t)
}

func (pc *uotPacketConn) SetReadDeadline(t time.Time) error {
	pc.mu.Lock()
	pc.rdl = t
	pc.mu.Unlock()
	return nil
}

func (pc *uotPacketConn) SetWriteDeadline(t time.Time) error {
	pc.mu.Lock()
	pc.wdl = t
	pc.mu.Unlock()
	return pc.st.SetWriteDeadline(t)
}
