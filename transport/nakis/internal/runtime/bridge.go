package runtime

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/metacubex/mihomo/transport/nakis/internal/nmux"
	"github.com/metacubex/mihomo/transport/nakis/internal/protocol"
)

func (l *Lair) handleFlowBridge(ctx context.Context, st *nmux.Wisp) {
	host, port, n, err := protocol.UnpackAddr(st.Addr())
	if err != nil || n != len(st.Addr()) {
		_, _ = st.Write(protocol.Yelp(0, "bad request"))
		_ = st.CloseWrite()
		return
	}
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))
	// mihomo's listener API has no hook for the target connect result, so the
	// readiness byte goes out before the tunnel handler takes ownership. This
	// keeps the wire order the same as the reference server and avoids a
	// deadlock with reference clients that wait for Cozy before writing.
	if _, err := st.Write([]byte{protocol.Cozy}); err != nil {
		return
	}
	l.handler.HandleTCP(ctx, target, st)
}

func (l *Lair) handlePuffBridge(ctx context.Context, st *nmux.Wisp) {
	if len(st.Addr()) != 0 {
		_ = st.WritePuff(protocol.Yelp(0, "bad request"))
		return
	}
	if !l.reservePuff() {
		_ = st.WritePuff(protocol.Yelp(0, errPuffFull.Error()))
		return
	}
	defer l.puffMem.Add(-puffCost)
	pc := newServerPuffConn(st, udpIdleDefault)
	defer pc.Close()
	if err := st.WritePuff([]byte{protocol.Cozy}); err != nil {
		return
	}
	l.handler.HandleUDP(ctx, st.RemoteAddr(), pc)
}

type puffAddr struct {
	host string
	port uint16
}

func (a puffAddr) Network() string { return "udp" }
func (a puffAddr) String() string {
	return net.JoinHostPort(a.host, strconv.Itoa(int(a.port)))
}

func puffAddrOf(host string, port uint16) net.Addr {
	if ip, err := netip.ParseAddr(host); err == nil {
		return &net.UDPAddr{IP: net.IP(ip.AsSlice()), Port: int(port)}
	}
	return puffAddr{host: host, port: port}
}

func puffHostPort(addr net.Addr) (string, uint16, error) {
	if addr == nil {
		return "", 0, errors.New("nakis: nil udp address")
	}
	if ua, ok := addr.(*net.UDPAddr); ok {
		return ua.IP.String(), uint16(ua.Port), nil
	}
	host, portStr, err := net.SplitHostPort(addr.String())
	if err != nil {
		return "", 0, err
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return "", 0, err
	}
	return host, uint16(port), nil
}

type serverPuffConn struct {
	st   *nmux.Wisp
	idle time.Duration

	rmu sync.Mutex
	wmu sync.Mutex

	mu        sync.Mutex
	closed    bool
	rdl, wdl  time.Time
	active    time.Time
	closeOnce sync.Once
}

func newServerPuffConn(st *nmux.Wisp, idle time.Duration) *serverPuffConn {
	if idle <= 0 {
		idle = udpIdleDefault
	}
	return &serverPuffConn{st: st, idle: idle, active: time.Now()}
}

func (pc *serverPuffConn) touch() {
	now := time.Now()
	pc.mu.Lock()
	pc.active = now
	pc.mu.Unlock()
}

func (pc *serverPuffConn) ReadFrom(p []byte) (int, net.Addr, error) {
	pc.rmu.Lock()
	defer pc.rmu.Unlock()
	for {
		pc.mu.Lock()
		closed, rdl, active := pc.closed, pc.rdl, pc.active
		pc.mu.Unlock()
		if closed {
			return 0, nil, net.ErrClosed
		}
		deadline := active.Add(pc.idle)
		if !rdl.IsZero() && rdl.Before(deadline) {
			deadline = rdl
		}
		_ = pc.st.SetReadDeadline(deadline)
		rec, err := pc.st.ReadPuff()
		if err != nil {
			if isTimeout(err) && time.Since(active) < pc.idle {
				if !rdl.IsZero() && !time.Now().Before(rdl) {
					return 0, nil, timeoutError{}
				}
				continue
			}
			return 0, nil, err
		}
		host, port, data, err := protocol.UnpackPuff(rec)
		if err != nil || port == 0 || len(data) == 0 {
			continue
		}
		pc.touch()
		n := copy(p, data)
		return n, puffAddrOf(host, port), nil
	}
}

func (pc *serverPuffConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	pc.mu.Lock()
	closed := pc.closed
	pc.mu.Unlock()
	if closed {
		return 0, net.ErrClosed
	}
	host, port, err := puffHostPort(addr)
	if err != nil {
		return 0, err
	}
	if port == 0 {
		return len(p), nil
	}
	rec, err := protocol.PackPuff(host, port, p)
	if err != nil {
		return 0, err
	}
	pc.wmu.Lock()
	err = pc.st.WritePuff(rec)
	pc.wmu.Unlock()
	if err != nil {
		return 0, err
	}
	pc.touch()
	return len(p), nil
}

func (pc *serverPuffConn) Close() error {
	pc.closeOnce.Do(func() {
		pc.mu.Lock()
		pc.closed = true
		pc.mu.Unlock()
		_ = pc.st.SetReadDeadline(time.Now())
		_ = pc.st.Close()
	})
	return nil
}

func (pc *serverPuffConn) LocalAddr() net.Addr  { return pc.st.LocalAddr() }
func (pc *serverPuffConn) RemoteAddr() net.Addr { return pc.st.RemoteAddr() }

func (pc *serverPuffConn) SetDeadline(t time.Time) error {
	pc.SetReadDeadline(t)
	return pc.SetWriteDeadline(t)
}

func (pc *serverPuffConn) SetReadDeadline(t time.Time) error {
	pc.mu.Lock()
	pc.rdl = t
	pc.mu.Unlock()
	return nil
}

func (pc *serverPuffConn) SetWriteDeadline(t time.Time) error {
	pc.mu.Lock()
	pc.wdl = t
	pc.mu.Unlock()
	return pc.st.SetWriteDeadline(t)
}

type timeoutError struct{}

func (timeoutError) Error() string   { return "i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }
