package proxydialer

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"

	C "github.com/metacubex/mihomo/constant"

	"github.com/stretchr/testify/require"
)

const maxTestRecursionDepth = 16

type fakeTunnel struct {
	C.Tunnel
	proxies map[string]C.Proxy
}

func (f *fakeTunnel) Proxies() map[string]C.Proxy {
	return f.proxies
}

// chainProxy mimics a proxy or proxy-group whose DialContext / ListenPacketContext
// delegates to another proxy through NewByName (e.g., a group member with dialer-proxy
// pointing back to its parent group, or a multi-hop cycle).
type chainProxy struct {
	C.Proxy
	name   string
	next   string
	tunnel C.Tunnel
	depth  *atomic.Int32
}

func (p *chainProxy) Name() string { return p.name }

func (p *chainProxy) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	if p.depth.Add(1) > maxTestRecursionDepth {
		return nil, errors.New("test recursion limit exceeded")
	}
	defer p.depth.Add(-1)

	if p.next == "" {
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return &fakeConn{raw: c1}, nil
	}
	d := NewByName(p.next, p.tunnel)
	c, err := d.DialContext(ctx, "tcp", "127.0.0.1:443")
	if err != nil {
		return nil, err
	}
	return &fakeConn{raw: c}, nil
}

func (p *chainProxy) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	if p.depth.Add(1) > maxTestRecursionDepth {
		return nil, errors.New("test recursion limit exceeded")
	}
	defer p.depth.Add(-1)

	if p.next == "" {
		return nil, errors.New("leaf reached")
	}
	d := NewByName(p.next, p.tunnel)
	_, err := d.ListenPacket(ctx, "udp", "", netip.MustParseAddrPort("127.0.0.1:53"))
	return nil, err
}

type fakeConn struct {
	C.Conn
	raw net.Conn
}

func (f *fakeConn) Close() error                  { return f.raw.Close() }
func (f *fakeConn) RemoteDestination() string     { return "" }
func (f *fakeConn) Chains() C.Chain               { return nil }
func (f *fakeConn) ProviderNames() []string       { return nil }
func (f *fakeConn) ProviderChains() C.Chain       { return nil }
func (f *fakeConn) AppendToChains(C.ProxyAdapter) {}

func TestByNameProxyDialer_RejectsDirectAndMultiHopCycles(t *testing.T) {
	t.Run("direct self-cycle through group", func(t *testing.T) {
		var depth atomic.Int32
		tun := &fakeTunnel{proxies: map[string]C.Proxy{}}
		// Group "DIALER" selects "HK", and "HK" has dialer-proxy: "DIALER".
		tun.proxies["DIALER"] = &chainProxy{name: "DIALER", next: "DIALER", tunnel: tun, depth: &depth}

		d := NewByName("DIALER", tun)
		_, err := d.DialContext(context.Background(), "tcp", "127.0.0.1:443")
		require.Error(t, err)
		require.Contains(t, err.Error(), "circular dialer-proxy")
		require.NotContains(t, err.Error(), "recursion limit exceeded")
	})

	t.Run("two-hop cycle across groups (TCP)", func(t *testing.T) {
		var depth atomic.Int32
		tun := &fakeTunnel{proxies: map[string]C.Proxy{}}
		tun.proxies["G1"] = &chainProxy{name: "G1", next: "G2", tunnel: tun, depth: &depth}
		tun.proxies["G2"] = &chainProxy{name: "G2", next: "G1", tunnel: tun, depth: &depth}

		d := NewByName("G1", tun)
		_, err := d.DialContext(context.Background(), "tcp", "127.0.0.1:443")
		require.Error(t, err)
		require.Contains(t, err.Error(), "circular dialer-proxy")
		require.NotContains(t, err.Error(), "recursion limit exceeded")
	})

	t.Run("two-hop cycle across groups (UDP)", func(t *testing.T) {
		var depth atomic.Int32
		tun := &fakeTunnel{proxies: map[string]C.Proxy{}}
		tun.proxies["G1"] = &chainProxy{name: "G1", next: "G2", tunnel: tun, depth: &depth}
		tun.proxies["G2"] = &chainProxy{name: "G2", next: "G1", tunnel: tun, depth: &depth}

		d := NewByName("G1", tun)
		_, err := d.ListenPacket(context.Background(), "udp", "", netip.MustParseAddrPort("127.0.0.1:53"))
		require.Error(t, err)
		require.Contains(t, err.Error(), "circular dialer-proxy")
		require.NotContains(t, err.Error(), "recursion limit exceeded")
	})

	t.Run("acyclic multi-hop chain succeeds", func(t *testing.T) {
		var depth atomic.Int32
		tun := &fakeTunnel{proxies: map[string]C.Proxy{}}
		tun.proxies["LANDING"] = &chainProxy{name: "LANDING", next: "TRANSIT", tunnel: tun, depth: &depth}
		tun.proxies["TRANSIT"] = &chainProxy{name: "TRANSIT", next: "", tunnel: tun, depth: &depth}

		d := NewByName("LANDING", tun)
		conn, err := d.DialContext(context.Background(), "tcp", "127.0.0.1:443")
		require.NoError(t, err)
		require.NotNil(t, conn)
		_ = conn.Close()
	})
}
