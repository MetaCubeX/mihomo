package runtime

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/metacubex/mihomo/transport/nakis/internal/nmux"
	"github.com/metacubex/mihomo/transport/nakis/internal/protocol"
)

// DialFunc opens the carrier connection. Mihomo plugs its own dialer in here
// so Nakis traffic follows the outbound's interface, routing mark and proxy
// chain instead of the process default route.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Handler is mihomo's inbound hand-off. The runtime still owns Nakis framing,
// flow control, replay protection and UDP association limits; the handler only
// routes the decoded target through mihomo's tunnel.
type Handler interface {
	HandleTCP(ctx context.Context, target string, conn net.Conn)
	HandleUDP(ctx context.Context, remote net.Addr, conn net.PacketConn)
}

// SetHandler installs the inbound tunnel handler before Serve is started.
func (l *Lair) SetHandler(h Handler) { l.handler = h }

type dialConn struct {
	net.Conn
	cancel context.CancelFunc
}

func (c *dialConn) Close() error {
	c.cancel()
	return c.Conn.Close()
}

// CloseWrite forwards a half-close to the Nakis flow so mihomo's duplex copy
// can finish request/response protocols without tearing down the read side.
func (c *dialConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// DialTCP opens one flow stream and waits for the peer's Cozy/Yelp reply like
// the reference implementation. Mihomo's listener bridge sends Cozy as soon as
// the flow is dispatched, so waiting keeps dial error propagation compatible
// without blocking connection-first protocols such as TLS.
func (k *Kitten) DialTCP(ctx context.Context, host string, port uint16) (net.Conn, error) {
	addr, err := protocol.PackAddr(host, port)
	if err != nil {
		return nil, err
	}
	k.mu.Lock()
	k.used++
	k.mu.Unlock()
	acqCtx, cancel := context.WithTimeout(ctx, acquireTimeoutDefault)
	st, car, err := k.openWisp(acqCtx, nmux.KindFlow, addr)
	cancel()
	if err != nil {
		return nil, err
	}
	connCtx, connCancel := context.WithCancel(k.ctx)
	r := newReplayConn(k, connCtx, addr, st, car)
	_ = r.SetDeadline(time.Now().Add(acquireTimeoutDefault))
	if err := r.WaitReply(); err != nil {
		_ = r.SetDeadline(time.Time{})
		_ = r.Abort()
		connCancel()
		return nil, err
	}
	_ = r.SetDeadline(time.Time{})
	return &dialConn{Conn: r, cancel: connCancel}, nil
}

// OpenPuff opens a UDP association and consumes its readiness reply.
func (k *Kitten) OpenPuff(ctx context.Context) (*nmux.Wisp, error) {
	k.mu.Lock()
	k.used++
	k.mu.Unlock()
	acqCtx, cancel := context.WithTimeout(ctx, acquireTimeoutDefault)
	st, _, err := k.openWisp(acqCtx, nmux.KindPuff, nil)
	cancel()
	if err != nil {
		return nil, err
	}
	_ = st.SetReadDeadline(time.Now().Add(acquireTimeoutDefault))
	ack, err := st.ReadPuff()
	_ = st.SetReadDeadline(time.Time{})
	if err != nil {
		_ = st.Abort()
		return nil, err
	}
	switch {
	case len(ack) == 1 && ack[0] == protocol.Cozy:
		return st, nil
	case len(ack) >= 3 && ack[0] == protocol.Oops:
		n := int(ack[2])
		if 3+n <= len(ack) {
			_ = st.Abort()
			return nil, &protocol.MewError{Code: ack[1], Msg: string(ack[3 : 3+n])}
		}
	}
	_ = st.Abort()
	return nil, errors.New("udp association refused")
}
