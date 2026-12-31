package tsubasa

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/common/contextutils"
)

var (
	errHandshakeTimeout = errors.New("tsubasa: handshake timed out")
	errNoPathDialer     = errors.New("tsubasa: a port list requires a path dialer")
)

// DialFunc returns a dedicated UDP socket and the server address for WriteTo.
// A replacement session calls it again to resolve the server afresh.
type DialFunc func(context.Context) (net.PacketConn, net.Addr, error)

// ServerDialer keeps the configured port available while the server name
// is still resolving. An IP-only alternate can then dial independently.
type ServerDialer struct {
	Dial DialFunc
	Port uint16
}

type Client struct {
	*clientPeer
	peers     []*clientPeer
	keys      *credentials
	lookCache lookCache
	ctx       context.Context
	cancel    context.CancelFunc
	gate      chan struct{}
	starting  chan context.CancelFunc
	streams   *mux
	token     byte
	pending   sync.WaitGroup
}

// The primary and the fallback servers have independent handshake state.
// The gate protects the active peer and its session throughout a switch.
type clientPeer struct {
	owner     *Client
	index     int
	config    Config
	dialer    ServerDialer
	current   *session
	retryPort int
	look      lookHistory
}

func (c *Config) validateClient() error {
	if err := c.Validate(); err != nil {
		return err
	}
	if len(c.Users) != 0 || len(c.Peers) != 0 {
		return errors.New("tsubasa: users and peers are only supported on the server")
	}
	// Path discovery and calibration keep using these after a reload.
	c.Ports = append([]uint16(nil), c.Ports...)
	c.Also = append([]netip.AddrPort(nil), c.Also...)
	c.Calibration.Sizes = append([]int(nil), c.Calibration.Sizes...)
	return nil
}

// NewClient uses the first server as the primary and the rest as fallbacks.
func NewClient(config Config, servers []ServerDialer) (*Client, error) {
	if err := config.validateClient(); err != nil {
		return nil, err
	}
	if len(servers) == 0 {
		return nil, errors.New("tsubasa: missing server")
	}
	if len(config.Ports) != 0 && config.DialPath == nil {
		return nil, errNoPathDialer
	}
	c := &Client{
		peers:    make([]*clientPeer, len(servers)),
		gate:     make(chan struct{}, 1),
		starting: make(chan context.CancelFunc, 1),
	}
	for i, server := range servers {
		if server.Dial == nil {
			return nil, errors.New("tsubasa: missing UDP dialer")
		}
		c.peers[i] = &clientPeer{owner: c, index: i, config: config, dialer: server}
	}
	c.clientPeer = c.peers[0]
	c.ctx, c.cancel = context.WithCancel(context.Background())
	return c, nil
}

// UpdateConfig negotiates a replacement link while the current streams
// continue to run. A failed handshake leaves the old settings in effect.
// The server list and the shared identity stay fixed.
func (c *Client) UpdateConfig(ctx context.Context, config Config) error {
	if err := config.validateClient(); err != nil {
		return err
	}
	if err := c.acquire(ctx, true); err != nil {
		return err
	}
	defer func() { <-c.gate }()
	if c.config.Password != config.Password {
		return errors.New("tsubasa: client credentials cannot be changed on an active client")
	}
	if config.DialPath == nil {
		config.DialPath = c.config.DialPath
		if len(config.Ports) != 0 && config.DialPath == nil {
			return errNoPathDialer
		}
	}
	peers := make([]*clientPeer, len(c.peers))
	for i, p := range c.peers {
		peers[i] = &clientPeer{owner: c, index: i, config: config, dialer: p.dialer}
	}
	next := peers[c.index]
	if c.current != nil {
		if err := c.switchLink(ctx, next); err != nil {
			return err
		}
	} else {
		c.clientPeer = next
	}
	c.peers = peers
	return nil
}

func (c *Client) DialContext(ctx context.Context, network, address string) (*Conn, error) {
	switch network {
	case "tcp":
		if strings.HasPrefix(address, "udp:") {
			return nil, errMalformed
		}
	case "udp":
		address = "udp:" + address
	default:
		return nil, net.UnknownNetworkError(network)
	}
	if err := checkTarget(address); err != nil {
		return nil, err
	}
	m, err := c.lockMux(ctx)
	if err != nil {
		return nil, err
	}
	defer m.mu.Unlock()
	return m.open(address)
}

func (c *Client) ListenPacket(ctx context.Context) (*PacketConn, error) {
	m, err := c.lockMux(ctx)
	if err != nil {
		return nil, err
	}
	defer m.mu.Unlock()
	if m.wire.caps&capDatagram == 0 {
		return nil, ErrNoDatagrams
	}
	pc := &PacketConn{mux: m, flows: make(map[string]*Conn)}
	m.packetConns[pc] = struct{}{}
	return pc, nil
}

func (c *Client) nextToken() uint32 {
	c.token++
	return 0x80000000 | randomID()&0x7fffff00 | uint32(c.token)
}

func (c *Client) initKeys(ctx context.Context) error {
	if c.keys == nil {
		keys, err := deriveContext(ctx, c.config.Password)
		if err != nil {
			return err
		}
		c.keys = keys
	}
	return ctx.Err()
}

// lockMux keeps the session locked until the caller registers the stream
// or PacketConn. An idle QUIC flow can retire the mux just before we lock it.
func (c *Client) lockMux(ctx context.Context) (*mux, error) {
	retried := false
	for {
		if err := c.acquire(ctx, false); err != nil {
			return nil, err
		}
		m, err := c.connect(ctx)
		<-c.gate
		if err != nil {
			return nil, err
		}
		if m == nil {
			continue
		}
		m.mu.Lock()
		if m.err == nil {
			return m, nil
		}
		err = m.err
		m.mu.Unlock()
		if retried || err != errSessionClosed {
			return nil, err
		}
		retried = true
	}
}

// connect returns (nil, nil) when a settings change interrupted startup.
// Re-entering the gate lets the change take effect before the next attempt.
func (c *Client) connect(ctx context.Context) (*mux, error) {
	if s := c.current; s != nil {
		s.mu.Lock()
		if s.closed == nil {
			if c.streams.err != nil {
				c.streams = s.newMux(c.nextToken())
			}
			s.mu.Unlock()
			return c.streams, nil
		}
		s.mu.Unlock()
		select {
		case <-s.stopped:
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-c.ctx.Done():
			return nil, net.ErrClosed
		}
	}
	dialCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := contextutils.AfterFunc(c.ctx, cancel)
	defer stop()
	if err := c.initKeys(dialCtx); err != nil {
		return nil, err
	}
	c.starting <- cancel
	s, peer, err := c.firstSession(dialCtx)
	select {
	case <-c.starting:
	default:
		if s != nil {
			s.discard()
		}
		return nil, nil
	}
	if err != nil || dialCtx.Err() != nil {
		if s != nil {
			s.discard()
		}
		if c.ctx.Err() != nil {
			return nil, net.ErrClosed
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	if old := peer.current; old != nil {
		if addrPort(old.remote).Addr().Unmap() == addrPort(s.remote).Addr().Unmap() {
			s.inheritCalibration(old)
			s.inheritLink(old)
			s.previous = old.previous
			s.previous.detach()
		}
		s.tune = old.tune
	}
	c.install(peer, s)
	return c.streams, nil
}

func (c *Client) install(peer *clientPeer, s *session) {
	c.current = nil
	c.clientPeer = peer
	c.current = s
	c.streams = s.newMux(c.nextToken())
	s.startClient(c)
}

// Resolve the configured server on every reconnect. Previously advertised
// ports belong only to the IP which authenticated them.
func (c *clientPeer) alternate(server, at netip.AddrPort) netip.AddrPort {
	if c.config.DialPath == nil || !server.IsValid() {
		return netip.AddrPort{}
	}
	var targets []netip.AddrPort
	if s := c.current; s != nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		if p := s.plan; p != nil && p.server == server {
			targets = append(targets, p.places...)
			for _, port := range p.spare {
				targets = append(targets, netip.AddrPortFrom(server.Addr(), port))
			}
		}
	}
	if len(targets) == 0 {
		targets = c.config.endpoints(server, []uint16{server.Port()})
	}
	others := targets[:0]
	for _, target := range targets {
		if target != at {
			others = append(others, target)
		}
	}
	if len(others) == 0 {
		return netip.AddrPort{}
	}
	next := others[c.retryPort%len(others)]
	c.retryPort++
	return next
}

func (c *clientPeer) establish(ctx context.Context, r *renewal) (*session, error) {
	var invited *invitation
	if r != nil {
		invited = r.invited
	}
	ctx, cancel := context.WithTimeout(ctx, invited.timeout())
	defer cancel()
	conn, err := c.firstSocket(ctx)
	if err != nil {
		return nil, err
	}
	mode := c.config.mode()
	if c.config.Autotune > 0 && c.current != nil {
		c.current.mu.Lock()
		mode = c.current.wire.mode
		c.current.mu.Unlock()
	}
	var s *session
	if mode == quic {
		s, err = c.connectQUIC(ctx, conn, r)
	} else {
		s, err = c.connectNative(ctx, conn, mode, invited)
	}
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	if c.owner.ctx.Err() != nil {
		err = net.ErrClosed
	}
	if err != nil {
		if s != nil {
			s.discard()
		}
		return nil, fmt.Errorf("tsubasa: establish session: %w", err)
	}
	return s, nil
}

func (c *clientPeer) connected(w *wire, conn dialedSocket, trip time.Duration) *session {
	local := conn.LocalAddr()
	if local == nil {
		local = &net.UDPAddr{IP: net.IPv4zero}
	}
	s := newSession(w, c.config, local, conn.remote)
	s.handshakeRTT = trip
	s.paths[0].tx.rtt, s.paths[0].tx.deviation = trip, trip/2
	s.paths[0].conn = conn.PacketConn
	return s
}

// discard releases sockets of a candidate that never entered the send loop.
func (s *session) discard() {
	for _, p := range s.paths {
		if p != nil && p.conn != nil {
			_ = p.conn.Close()
		}
	}
}

func timeout(err error) bool {
	var e net.Error
	return errors.As(err, &e) && e.Timeout()
}

func (c *Client) Close() error {
	c.cancel()
	c.gate <- struct{}{}
	defer func() { <-c.gate }()
	if c.current != nil {
		c.current.end()
		timer := time.AfterFunc(closeTimeout, c.current.releaseSockets)
		<-c.current.stopped
		timer.Stop()
		c.current = nil
		c.streams = nil
	}
	c.pending.Wait()
	return nil
}
