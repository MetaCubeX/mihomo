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
	err := c.Conn.Close()
	c.cancel()
	return err
}

// DialTCP opens one flow stream. It deliberately does not wait for the peer's
// Cozy byte: mihomo's listener cannot report a successful target connect at
// this layer, and waiting would deadlock connection-first protocols such as
// TLS. The replay connection consumes the reply on the first read and keeps
// the reference semantics for the direct (non-mihomo) server.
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
	return &dialConn{
		Conn:   newReplayConn(k, connCtx, addr, st, car),
		cancel: connCancel,
	}, nil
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
