//go:build !no_naive && with_naive && with_naive_bridge && ((linux && !android && (((amd64 || arm64 || 386 || arm || riscv64 || loong64) && (cgo || with_purego)) || ((mipsle || (mips64le && !with_musl)) && cgo && !with_purego))) || (darwin && !ios && (amd64 || arm64) && (cgo || with_purego)) || (windows && with_purego && (amd64 || arm64)))

package outbound

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	M "github.com/metacubex/sing/common/metadata"
	"github.com/metacubex/sing/common/uot"
	mdns "github.com/miekg/dns"
	"github.com/sagernet/cronet-go"
	_ "github.com/sagernet/cronet-go/all"
	SM "github.com/sagernet/sing/common/metadata"
)

// Naive uses Chromium's Cronet network stack. Engines start lazily to avoid
// allocating Chromium resources for nodes that are never selected.
type Naive struct {
	*Base
	option      *NaiveOption
	client      naiveEngine
	newClient   func() (naiveEngine, error)
	cancel      context.CancelFunc
	mu          sync.Mutex
	started     bool
	closed      bool
	active      int
	idleTimer   *time.Timer
	idleTimeout time.Duration
}

type naiveEngine interface {
	Start() error
	Dial(context.Context, SM.Socksaddr) (net.Conn, error)
	Close() error
}

type cronetEngine struct{ *cronet.NaiveClient }

func (e *cronetEngine) Dial(ctx context.Context, dst SM.Socksaddr) (net.Conn, error) {
	return e.NaiveClient.DialEarly(ctx, dst)
}

const naiveIdleTimeout = 120 * time.Second

type naiveLeaseConn struct {
	net.Conn
	once     sync.Once
	release  func()
	closeErr error
}

func (c *naiveLeaseConn) Close() error {
	c.once.Do(func() {
		c.closeErr = c.Conn.Close()
		c.release()
	})
	return c.closeErr
}

type naiveDialer struct {
	inner        C.Dialer
	server       SM.Socksaddr
	localhostSNI bool
}

func (d *naiveDialer) allowed(dst SM.Socksaddr) bool {
	return dst.Port == d.server.Port && strings.EqualFold(strings.TrimSuffix(dst.AddrString(), "."), strings.TrimSuffix(d.server.AddrString(), "."))
}
func (d *naiveDialer) DialContext(ctx context.Context, network string, dst SM.Socksaddr) (net.Conn, error) {
	if !d.allowed(dst) {
		// Chromium resolves localhost internally instead of via its DNS callback.
		// Map its loopback result to the configured server; never dial the probe.
		if d.localhostSNI && dst.Port == d.server.Port && dst.Addr.IsLoopback() {
			dst = d.server
		} else {
			return nil, fmt.Errorf("naive: refusing unrelated connection to %s", dst)
		}
	}
	return d.inner.DialContext(ctx, network, dst.String())
}
func (d *naiveDialer) ListenPacket(ctx context.Context, dst SM.Socksaddr) (net.PacketConn, error) {
	if !d.allowed(dst) {
		return nil, fmt.Errorf("naive: refusing unrelated packet connection to %s", dst)
	}
	return d.inner.ListenPacket(ctx, "udp", "", dst.AddrPort())
}

func naiveDNS(ctx context.Context, q *mdns.Msg) *mdns.Msg {
	r := resolver.ProxyServerHostResolver
	if r == nil {
		r = resolver.SystemResolver
	}
	if r != nil {
		if reply, err := r.ExchangeContext(ctx, q); err == nil && reply != nil {
			return reply
		}
	}
	reply := new(mdns.Msg)
	reply.SetRcode(q, mdns.RcodeServerFailure)
	return reply
}

func naiveServerName(option NaiveOption) string {
	if option.SNI != "" {
		return option.SNI
	}
	return option.Server
}

func NewNaive(option NaiveOption) (*Naive, error) {
	if option.SkipCertVerify {
		return nil, errors.New("naive: skip-cert-verify is unsupported by Cronet; configure a trusted CA")
	}
	if option.Server == "" || option.Port < 1 || option.Port > 65535 {
		return nil, errors.New("naive: invalid server or port")
	}
	addr := net.JoinHostPort(option.Server, strconv.Itoa(option.Port))
	server := SM.ParseSocksaddrHostPort(option.Server, uint16(option.Port))
	base := NewBase(BaseOption{Name: option.Name, Addr: addr, Type: C.Naive, ProviderName: option.ProviderName, UDP: option.UDP, TFO: option.TFO, MPTCP: option.MPTCP, Interface: option.Interface, RoutingMark: option.RoutingMark, Prefer: option.IPVersion})
	base.dialer = option.NewDialer(base.DialOptions())
	var root string
	if option.CertificatePath != "" {
		data, err := os.ReadFile(C.Path.Resolve(option.CertificatePath))
		if err != nil {
			return nil, fmt.Errorf("naive: read CA: %w", err)
		}
		root = string(data)
	}
	ctx, cancel := context.WithCancel(context.Background())
	window := option.ReceiveWindow
	if window == 0 {
		window = 4 * 1024 * 1024
	}
	sessionWindow := option.QUICSessionReceiveWindow
	if sessionWindow == 0 {
		sessionWindow = 8 * 1024 * 1024
	}
	serverName := naiveServerName(option)
	newClient := func() (naiveEngine, error) {
		client, err := cronet.NewNaiveClient(cronet.NaiveClientOptions{Context: ctx, ServerAddress: server, ServerName: option.SNI, Username: option.Username, Password: option.Password, QUIC: option.QUIC, ReceiveWindow: window, QUICSessionReceiveWindow: sessionWindow, TrustedRootCertificates: root, Dialer: &naiveDialer{inner: base.dialer, server: server, localhostSNI: strings.EqualFold(strings.TrimSuffix(serverName, "."), "localhost")}, DNSResolver: naiveDNS})
		if err != nil {
			return nil, err
		}
		return &cronetEngine{client}, nil
	}
	client, err := newClient()
	if err != nil {
		cancel()
		return nil, fmt.Errorf("naive: %w", err)
	}
	return &Naive{Base: base, option: &option, client: client, newClient: newClient, cancel: cancel, idleTimeout: naiveIdleTimeout}, nil
}
func (n *Naive) startLocked() error {
	if n.closed {
		return net.ErrClosed
	}
	if n.started {
		return nil
	}
	if n.client == nil {
		client, err := n.newClient()
		if err != nil {
			return err
		}
		n.client = client
	}
	if err := n.client.Start(); err != nil {
		_ = n.client.Close()
		n.client = nil
		return err
	}
	n.started = true
	return nil
}
func (n *Naive) dial(ctx context.Context, dest SM.Socksaddr) (net.Conn, error) {
	n.mu.Lock()
	if n.idleTimer != nil {
		n.idleTimer.Stop()
		n.idleTimer = nil
	}
	if err := n.startLocked(); err != nil {
		n.mu.Unlock()
		return nil, err
	}
	c, err := n.client.Dial(ctx, dest)
	if err != nil {
		n.scheduleIdleLocked()
		n.mu.Unlock()
		return nil, err
	}
	n.active++
	lease := &naiveLeaseConn{Conn: c, release: n.release}
	n.mu.Unlock()
	// DialEarly only starts a Cronet stream; wait for the CONNECT response so
	// authentication, certificate and cancellation failures reach Mihomo's
	// existing dial retry and health-check paths. Do not hold n.mu while waiting.
	if early, ok := c.(interface{ HandshakeContext(context.Context) error }); ok {
		if err := early.HandshakeContext(ctx); err != nil {
			_ = lease.Close()
			return nil, err
		}
	}
	return lease, nil
}

func (n *Naive) release() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.active--
	if n.active == 0 {
		n.scheduleIdleLocked()
	}
}

func (n *Naive) scheduleIdleLocked() {
	if n.closed || !n.started || n.active != 0 {
		return
	}
	if n.idleTimer != nil {
		n.idleTimer.Stop()
	}
	var timer *time.Timer
	timer = time.AfterFunc(n.idleTimeout, func() {
		n.mu.Lock()
		defer n.mu.Unlock()
		if n.closed || n.active != 0 || n.idleTimer != timer {
			return
		}
		n.idleTimer = nil
		_ = n.client.Close()
		n.client = nil
		n.started = false
	})
	n.idleTimer = timer
}
func (n *Naive) DialContext(ctx context.Context, m *C.Metadata) (C.Conn, error) {
	c, err := n.dial(ctx, SM.ParseSocksaddrHostPort(m.String(), m.DstPort))
	if err != nil {
		return nil, err
	}
	return NewConn(c, n), nil
}
func (n *Naive) ListenPacketContext(ctx context.Context, m *C.Metadata) (C.PacketConn, error) {
	if !n.option.UDP {
		return nil, C.ErrNotSupport
	}
	if err := n.ResolveUDP(ctx, m); err != nil {
		return nil, err
	}
	dest := uot.RequestDestination(2)
	c, err := n.dial(ctx, SM.ParseSocksaddr(dest.String()))
	if err != nil {
		return nil, err
	}
	packetDest := M.SocksaddrFromNet(m.UDPAddr())
	return NewPacketConn(N.NewThreadSafePacketConn(uot.NewLazyConn(c, uot.Request{Destination: packetDest})), n), nil
}
func (n *Naive) SupportUOT() bool { return true }
func (n *Naive) ProxyInfo() C.ProxyInfo {
	info := n.Base.ProxyInfo()
	info.DialerProxy = n.option.DialerProxy
	return info
}
func (n *Naive) Close() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return nil
	}
	n.closed = true
	if n.idleTimer != nil {
		n.idleTimer.Stop()
		n.idleTimer = nil
	}
	n.cancel()
	if n.client == nil {
		return nil
	}
	err := n.client.Close()
	n.client = nil
	n.started = false
	return err
}
