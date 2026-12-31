package tsubasa

import (
	"bytes"
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/common/contextutils"
)

const (
	joinPathSize  = sessionIDSize + 1 // session and path IDs
	joinReturning = 1

	// The HERE field answers a returning client's path request.
	joinMissing = 0
	joinPresent = 1
)

// A path joining an authenticated link can carry data with its first
// flight. Regular packets use the path's new connection ID after the reply.
type quicFlow struct {
	dialedSocket
	history *lookHistory
	visit   *siteHello
	choice  flowChoice
	id      [quicCIDSize]byte
	mu      sync.Mutex
	tries   int
	started bool
	ready   atomic.Bool
	flight  *quicFlight
	held    [][]byte
}

func (p *pathPlan) joinHello(w *wire, id byte) (*clientExchange, error) {
	x, err := w.credentials.initiate(quic, p.peer.config.capabilities())
	if err != nil {
		return nil, err
	}
	x.oneKey, x.returning = w.peerCaps&capTwoKeys == 0, w.peerCaps&capBack != 0
	x.join = append(be.AppendUint32(nil, w.id), id)
	if x.returning {
		x.join = append(x.join, joinReturning)
	}
	return x, nil
}

func (p *pathPlan) flowSite(w *wire, id byte, offset int) siteChoice {
	index := p.siteIndex + offset
	if w.peerCaps&capElsewhere != 0 {
		index += int(id)
	}
	return p.peer.siteFor(p.server, index, false)
}

func (x *clientExchange) returnID(w *wire, id byte) [quicCIDSize]byte {
	return w.flowID(w.id, id, expand(w.psk, "tsubasa quic flow|", quicFlowSize, x.priv.PublicKey().Bytes()))
}

func (p *pathPlan) joinQUIC(ctx context.Context, conn dialedSocket, w *wire, id byte) (net.PacketConn, error) {
	stop := contextutils.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	x, err := p.joinHello(w, id)
	if err != nil {
		return conn.PacketConn, err
	}
	choice := p.peer.chooseFlow(conn, p.flowSite(w, id, 0), id != 0, "", "")
	name := choice.name
	v := p.peer.look.sent(addrPort(conn.remote), name)
	if !x.returning {
		reply, err := x.quicHandshake(ctx, conn, name, nil, 2*p.trip+quicRetry)
		if reply != nil {
			p.peer.look.answered(v)
		}
		return conn.PacketConn, err
	}
	f, err := x.newFlight(name)
	if err != nil {
		return conn.PacketConn, err
	}
	if err := f.send(conn); err != nil {
		return conn.PacketConn, err
	}
	return &quicFlow{dialedSocket: conn, flight: f, id: x.returnID(w, id), history: &p.peer.look, visit: v, choice: choice}, nil
}

// Serialize early data with the reader's retries and final flight.
func (c *quicFlow) WriteTo(b []byte, addr net.Addr) (int, error) {
	if len(b) < quicClientHeaderSize {
		return 0, errMalformed
	}
	if c.ready.Load() {
		return c.PacketConn.WriteTo(b, addr)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.flight != nil {
		if len(b)-quicClientHeaderSize+earlyHeader <= initialSize {
			if _, err := c.PacketConn.WriteTo(c.flight.early(b), addr); err != nil {
				return 0, err
			}
		} else if len(c.held) < 64 {
			c.held = append(c.held, bytes.Clone(b))
		}
		return len(b), nil
	}
	return c.PacketConn.WriteTo(b, addr)
}

func (c *quicFlow) answered() error {
	if err := c.SetReadDeadline(time.Time{}); err != nil {
		return err
	}
	for _, b := range c.held {
		if _, err := c.PacketConn.WriteTo(b, c.remote); err != nil {
			return err
		}
	}
	c.held = nil
	c.flight = nil
	c.ready.Store(true)
	return nil
}

func (c *quicFlow) retry() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.tries >= 3 {
		return c.answered()
	}
	c.tries++
	if err := c.flight.send(c.dialedSocket); err != nil {
		return err
	}
	return c.SetReadDeadline(time.Now().Add(quicRetry << c.tries))
}

func (c *quicFlow) receive(b []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	w, err := c.flight.receive(c.dialedSocket, b)
	if err != nil || w == nil {
		return err
	}
	c.history.answered(c.visit)
	if c.flight.x.gone {
		return errSessionClosed
	}
	return c.answered()
}

func (c *quicFlow) ReadFrom(b []byte) (int, net.Addr, error) {
	if !c.started {
		c.started = true
		if err := c.SetReadDeadline(time.Now().Add(quicRetry)); err != nil {
			return 0, nil, err
		}
	}
	for c.flight != nil {
		n, addr, err := c.PacketConn.ReadFrom(b)
		if err != nil {
			if !timeout(err) {
				return 0, nil, err
			}
			if err := c.retry(); err != nil {
				return 0, nil, err
			}
			continue
		}
		if n == 0 || b[0]&quicLongBit == 0 {
			return n, addr, nil
		}
		if err := c.receive(b[:n]); err != nil {
			return 0, nil, err
		}
	}
	return c.PacketConn.ReadFrom(b)
}

func (s *session) behindHello() bool {
	if s.plan == nil || s.wire.mode != quic {
		return false
	}
	if s.activePaths == 0 && s.rest.pending != 0 {
		return true
	}
	for _, p := range s.paths {
		if p != nil {
			if f, ok := p.conn.(*quicFlow); ok && !f.ready.Load() {
				return true
			}
		}
	}
	return false
}
