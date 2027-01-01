package outbound

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"

	"github.com/miekg/dns"
)

type stubMasqueResolver struct {
	mu      sync.Mutex
	records map[string][]netip.Addr
	lookups int
}

func (r *stubMasqueResolver) recordLookup() {
	r.mu.Lock()
	r.lookups++
	r.mu.Unlock()
}

func (r *stubMasqueResolver) lookupCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.lookups
}

func (r *stubMasqueResolver) LookupIP(_ context.Context, host string) ([]netip.Addr, error) {
	r.recordLookup()
	addrs := r.records[host]
	if len(addrs) == 0 {
		return nil, resolver.ErrIPNotFound
	}
	out := make([]netip.Addr, len(addrs))
	copy(out, addrs)
	return out, nil
}

func (r *stubMasqueResolver) LookupIPv4(_ context.Context, host string) ([]netip.Addr, error) {
	r.recordLookup()
	var out []netip.Addr
	for _, addr := range r.records[host] {
		if addr.Unmap().Is4() {
			out = append(out, addr.Unmap())
		}
	}
	if len(out) == 0 {
		return nil, resolver.ErrIPNotFound
	}
	return out, nil
}

func (r *stubMasqueResolver) LookupIPv6(_ context.Context, host string) ([]netip.Addr, error) {
	r.recordLookup()
	var out []netip.Addr
	for _, addr := range r.records[host] {
		if addr.Unmap().Is6() {
			out = append(out, addr.Unmap())
		}
	}
	if len(out) == 0 {
		return nil, resolver.ErrIPNotFound
	}
	return out, nil
}

func (r *stubMasqueResolver) ResolveECH(context.Context, string) ([]byte, error) {
	return nil, errors.New("not implemented")
}

func (r *stubMasqueResolver) ExchangeContext(context.Context, *dns.Msg) (*dns.Msg, error) {
	return nil, errors.New("not implemented")
}

func (r *stubMasqueResolver) Invalid() bool    { return true }
func (r *stubMasqueResolver) ClearCache()      {}
func (r *stubMasqueResolver) ResetConnection() {}

type stubMasqueConn struct {
	remote net.Addr
}

func (c *stubMasqueConn) Read([]byte) (int, error)         { return 0, errors.New("eof") }
func (c *stubMasqueConn) Write(p []byte) (int, error)      { return len(p), nil }
func (c *stubMasqueConn) Close() error                     { return nil }
func (c *stubMasqueConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *stubMasqueConn) RemoteAddr() net.Addr             { return c.remote }
func (c *stubMasqueConn) SetDeadline(time.Time) error      { return nil }
func (c *stubMasqueConn) SetReadDeadline(time.Time) error  { return nil }
func (c *stubMasqueConn) SetWriteDeadline(time.Time) error { return nil }

type stubMasqueIPStack struct {
	mu     sync.Mutex
	dialed []netip.AddrPort
}

func (s *stubMasqueIPStack) Start() error { return nil }

func (s *stubMasqueIPStack) DialTCP(_ context.Context, _ string, _, destination netip.AddrPort) (net.Conn, error) {
	s.mu.Lock()
	s.dialed = append(s.dialed, destination)
	s.mu.Unlock()
	return &stubMasqueConn{remote: net.TCPAddrFromAddrPort(destination)}, nil
}

func (s *stubMasqueIPStack) DialUDP(context.Context, string, netip.AddrPort, netip.AddrPort) (net.Conn, error) {
	return nil, errors.New("not implemented")
}
func (s *stubMasqueIPStack) DialIP(context.Context, string, netip.Addr, netip.Addr) (net.Conn, error) {
	return nil, errors.New("not implemented")
}
func (s *stubMasqueIPStack) ListenTCP(context.Context, string, netip.AddrPort) (net.Listener, error) {
	return nil, errors.New("not implemented")
}
func (s *stubMasqueIPStack) ListenUDP(context.Context, string, netip.AddrPort) (net.PacketConn, error) {
	return nil, errors.New("not implemented")
}
func (s *stubMasqueIPStack) ListenIP(context.Context, string, netip.Addr) (net.PacketConn, error) {
	return nil, errors.New("not implemented")
}
func (s *stubMasqueIPStack) Read([][]byte, []int, int) (int, error) {
	return 0, errors.New("not implemented")
}
func (s *stubMasqueIPStack) Write([][]byte, int) (int, error) {
	return 0, errors.New("not implemented")
}
func (s *stubMasqueIPStack) MTU() (int, error)     { return 1280, nil }
func (s *stubMasqueIPStack) Name() (string, error) { return "stub", nil }
func (s *stubMasqueIPStack) BatchSize() int        { return 1 }
func (s *stubMasqueIPStack) Close() error          { return nil }

func (s *stubMasqueIPStack) dialedAddrs() []netip.AddrPort {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]netip.AddrPort, len(s.dialed))
	copy(out, s.dialed)
	return out
}

type stubMasqueL4Client struct {
	mu     sync.Mutex
	dialed []netip.AddrPort
}

func (c *stubMasqueL4Client) DialContext(_ context.Context, _, address string) (net.Conn, error) {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.dialed = append(c.dialed, ap)
	c.mu.Unlock()
	return &stubMasqueConn{remote: net.TCPAddrFromAddrPort(ap)}, nil
}

func (c *stubMasqueL4Client) Close() error { return nil }

func (c *stubMasqueL4Client) dialedAddrs() []netip.AddrPort {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]netip.AddrPort, len(c.dialed))
	copy(out, c.dialed)
	return out
}

func withStubDefaultResolver(t *testing.T, r resolver.Resolver) {
	t.Helper()
	origDefault := resolver.DefaultResolver
	origDisableIPv6 := resolver.DisableIPv6
	origTCPConcurrent := dialer.GetTcpConcurrent()
	resolver.DefaultResolver = r
	resolver.DisableIPv6 = false
	dialer.SetTcpConcurrent(false)
	t.Cleanup(func() {
		resolver.DefaultResolver = origDefault
		resolver.DisableIPv6 = origDisableIPv6
		dialer.SetTcpConcurrent(origTCPConcurrent)
	})
}

func TestMasqueDialContextIPVersion(t *testing.T) {
	v4 := netip.MustParseAddr("198.51.100.1")
	v6 := netip.MustParseAddr("2001:db8::1")
	v4Cached := netip.MustParseAddr("198.51.100.9")
	v6Cached := netip.MustParseAddr("2001:db8::9")
	v4Mapped := netip.MustParseAddr("::ffff:198.51.100.1")
	remoteV6 := netip.MustParseAddr("2001:db8::77")

	defaultRecords := map[string][]netip.Addr{
		"dual.example.com":   {v4, v6},
		"v4only.example.com": {v4},
		"v6only.example.com": {v6},
	}

	testCases := []struct {
		name               string
		prefer             C.DNSPrefer
		remoteRecords      map[string][]netip.Addr
		host               string
		dstIP              netip.Addr
		wantRemote         netip.AddrPort
		wantErr            bool
		wantDefaultLookups int
		wantRemoteLookups  int
		forbidV4Dial       bool
		forbidV6Dial       bool
	}{
		{
			name:               "ipv6 overrides pre-resolved ipv4",
			prefer:             C.IPv6Only,
			host:               "dual.example.com",
			dstIP:              v4,
			wantRemote:         netip.AddrPortFrom(v6, 443),
			wantDefaultLookups: 1,
			forbidV4Dial:       true,
		},
		{
			name:               "ipv6 overrides pre-resolved ipv4-mapped ipv6",
			prefer:             C.IPv6Only,
			host:               "dual.example.com",
			dstIP:              v4Mapped,
			wantRemote:         netip.AddrPortFrom(v6, 443),
			wantDefaultLookups: 1,
			forbidV4Dial:       true,
		},
		{
			name:               "ipv6 errors on ipv4-only host instead of dialing pre-resolved ipv4",
			prefer:             C.IPv6Only,
			host:               "v4only.example.com",
			dstIP:              v4,
			wantErr:            true,
			wantDefaultLookups: 1,
			forbidV4Dial:       true,
		},
		{
			name:               "ipv4 overrides pre-resolved ipv6",
			prefer:             C.IPv4Only,
			host:               "dual.example.com",
			dstIP:              v6,
			wantRemote:         netip.AddrPortFrom(v4, 443),
			wantDefaultLookups: 1,
			forbidV6Dial:       true,
		},
		{
			name:               "ipv4 errors on ipv6-only host instead of dialing pre-resolved ipv6",
			prefer:             C.IPv4Only,
			host:               "v6only.example.com",
			dstIP:              v6,
			wantErr:            true,
			wantDefaultLookups: 1,
			forbidV6Dial:       true,
		},
		{
			name:               "ipv6-prefer overrides pre-resolved ipv4 on dual-stack host",
			prefer:             C.IPv6Prefer,
			host:               "dual.example.com",
			dstIP:              v4,
			wantRemote:         netip.AddrPortFrom(v6, 443),
			wantDefaultLookups: 1,
		},
		{
			name:               "ipv6-prefer falls back to ipv4 on ipv4-only host",
			prefer:             C.IPv6Prefer,
			host:               "v4only.example.com",
			dstIP:              v4,
			wantRemote:         netip.AddrPortFrom(v4, 443),
			wantDefaultLookups: 1,
		},
		{
			name:               "ipv4-prefer overrides pre-resolved ipv6 on dual-stack host",
			prefer:             C.IPv4Prefer,
			host:               "dual.example.com",
			dstIP:              v6,
			wantRemote:         netip.AddrPortFrom(v4, 443),
			wantDefaultLookups: 1,
		},
		{
			name:               "ipv4-prefer falls back to ipv6 on ipv6-only host",
			prefer:             C.IPv4Prefer,
			host:               "v6only.example.com",
			dstIP:              v6,
			wantRemote:         netip.AddrPortFrom(v6, 443),
			wantDefaultLookups: 1,
		},
		{
			name:               "ipv6 reuses matching pre-resolved ipv6 without extra lookup",
			prefer:             C.IPv6Only,
			host:               "dual.example.com",
			dstIP:              v6Cached,
			wantRemote:         netip.AddrPortFrom(v6Cached, 443),
			wantDefaultLookups: 0,
		},
		{
			name:               "ipv4 reuses matching pre-resolved ipv4 without extra lookup",
			prefer:             C.IPv4Only,
			host:               "dual.example.com",
			dstIP:              v4Cached,
			wantRemote:         netip.AddrPortFrom(v4Cached, 443),
			wantDefaultLookups: 0,
		},
		{
			name:               "dual reuses pre-resolved ipv4 without extra lookup",
			prefer:             C.DualStack,
			host:               "dual.example.com",
			dstIP:              v4Cached,
			wantRemote:         netip.AddrPortFrom(v4Cached, 443),
			wantDefaultLookups: 0,
		},
		{
			name:               "pure ip target bypasses dns resolution",
			prefer:             C.IPv6Only,
			host:               "",
			dstIP:              v4Cached,
			wantRemote:         netip.AddrPortFrom(v4Cached, 443),
			wantDefaultLookups: 0,
		},
		{
			name:               "remote resolver still resolves even when pre-resolved family matches",
			prefer:             C.IPv6Only,
			remoteRecords:      map[string][]netip.Addr{"dual.example.com": {remoteV6}},
			host:               "dual.example.com",
			dstIP:              v6Cached,
			wantRemote:         netip.AddrPortFrom(remoteV6, 443),
			wantDefaultLookups: 0,
			wantRemoteLookups:  1,
		},
	}

	for _, tc := range testCases {
		for _, mode := range []string{"tun", "l4"} {
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				defRes := &stubMasqueResolver{records: defaultRecords}
				withStubDefaultResolver(t, defRes)

				m := &Masque{
					Base: NewBase(BaseOption{
						Name:   "masque-test",
						Type:   C.Masque,
						Prefer: tc.prefer,
					}),
				}
				var remoteRes *stubMasqueResolver
				if tc.remoteRecords != nil {
					remoteRes = &stubMasqueResolver{records: tc.remoteRecords}
					m.resolver = remoteRes
				}

				var getDialed func() []netip.AddrPort
				if mode == "l4" {
					l4 := &stubMasqueL4Client{}
					m.l4Client = l4
					getDialed = l4.dialedAddrs
				} else {
					stack := &stubMasqueIPStack{}
					m.tunDevice = stack
					m.running.Store(true)
					getDialed = stack.dialedAddrs
				}

				meta := &C.Metadata{
					Host:    tc.host,
					DstIP:   tc.dstIP,
					DstPort: 443,
				}

				conn, err := m.DialContext(context.Background(), meta)
				if tc.wantErr {
					if err == nil {
						_ = conn.Close()
						t.Fatalf("DialContext() succeeded with remote=%v, want error", conn.RemoteAddr())
					}
				} else {
					if err != nil {
						t.Fatalf("DialContext() unexpected error: %v", err)
					}
					defer conn.Close()
					gotRemote := conn.RemoteAddr().String()
					if gotRemote != tc.wantRemote.String() {
						t.Fatalf("DialContext() remote = %s, want %s", gotRemote, tc.wantRemote.String())
					}
				}

				if got := defRes.lookupCount(); got != tc.wantDefaultLookups {
					t.Fatalf("default resolver lookups = %d, want %d", got, tc.wantDefaultLookups)
				}
				if remoteRes != nil {
					if got := remoteRes.lookupCount(); got != tc.wantRemoteLookups {
						t.Fatalf("remote resolver lookups = %d, want %d", got, tc.wantRemoteLookups)
					}
				}
				for _, dialed := range getDialed() {
					if tc.forbidV4Dial && dialed.Addr().Unmap().Is4() {
						t.Fatalf("unexpected IPv4 dial to %s", dialed)
					}
					if tc.forbidV6Dial && dialed.Addr().Unmap().Is6() {
						t.Fatalf("unexpected IPv6 dial to %s", dialed)
					}
				}
			})
		}
	}
}

func TestMasqueResolveUDPIPVersion(t *testing.T) {
	v4 := netip.MustParseAddr("198.51.100.1")
	v6 := netip.MustParseAddr("2001:db8::1")
	v4Cached := netip.MustParseAddr("198.51.100.9")
	v6Cached := netip.MustParseAddr("2001:db8::9")
	v4Mapped := netip.MustParseAddr("::ffff:198.51.100.1")
	remoteV6 := netip.MustParseAddr("2001:db8::77")

	defaultRecords := map[string][]netip.Addr{
		"dual.example.com":   {v4, v6},
		"v4only.example.com": {v4},
		"v6only.example.com": {v6},
	}

	testCases := []struct {
		name               string
		prefer             C.DNSPrefer
		remoteResolver     *stubMasqueResolver
		host               string
		dstIP              netip.Addr
		wantDstIP          netip.Addr
		wantErr            bool
		wantDefaultLookups int
		wantRemoteLookups  int
	}{
		{
			name:               "ipv6 overrides pre-resolved ipv4",
			prefer:             C.IPv6Only,
			host:               "dual.example.com",
			dstIP:              v4,
			wantDstIP:          v6,
			wantDefaultLookups: 1,
		},
		{
			name:               "ipv6 overrides pre-resolved ipv4-mapped ipv6",
			prefer:             C.IPv6Only,
			host:               "dual.example.com",
			dstIP:              v4Mapped,
			wantDstIP:          v6,
			wantDefaultLookups: 1,
		},
		{
			name:               "ipv6 errors on ipv4-only host",
			prefer:             C.IPv6Only,
			host:               "v4only.example.com",
			dstIP:              v4,
			wantErr:            true,
			wantDefaultLookups: 1,
		},
		{
			name:               "ipv4 overrides pre-resolved ipv6",
			prefer:             C.IPv4Only,
			host:               "dual.example.com",
			dstIP:              v6,
			wantDstIP:          v4,
			wantDefaultLookups: 1,
		},
		{
			name:               "ipv4 errors on ipv6-only host",
			prefer:             C.IPv4Only,
			host:               "v6only.example.com",
			dstIP:              v6,
			wantErr:            true,
			wantDefaultLookups: 1,
		},
		{
			name:               "ipv6-prefer overrides pre-resolved ipv4",
			prefer:             C.IPv6Prefer,
			host:               "dual.example.com",
			dstIP:              v4,
			wantDstIP:          v6,
			wantDefaultLookups: 1,
		},
		{
			name:               "ipv6-prefer falls back to ipv4 on ipv4-only host",
			prefer:             C.IPv6Prefer,
			host:               "v4only.example.com",
			dstIP:              v4,
			wantDstIP:          v4,
			wantDefaultLookups: 1,
		},
		{
			name:               "ipv4-prefer overrides pre-resolved ipv6",
			prefer:             C.IPv4Prefer,
			host:               "dual.example.com",
			dstIP:              v6,
			wantDstIP:          v4,
			wantDefaultLookups: 1,
		},
		{
			name:               "ipv4-prefer falls back to ipv6 on ipv6-only host",
			prefer:             C.IPv4Prefer,
			host:               "v6only.example.com",
			dstIP:              v6,
			wantDstIP:          v6,
			wantDefaultLookups: 1,
		},
		{
			name:               "ipv6 reuses matching pre-resolved ipv6",
			prefer:             C.IPv6Only,
			host:               "dual.example.com",
			dstIP:              v6Cached,
			wantDstIP:          v6Cached,
			wantDefaultLookups: 0,
		},
		{
			name:               "ipv4 reuses matching pre-resolved ipv4",
			prefer:             C.IPv4Only,
			host:               "dual.example.com",
			dstIP:              v4Cached,
			wantDstIP:          v4Cached,
			wantDefaultLookups: 0,
		},
		{
			name:               "dual reuses pre-resolved ipv4",
			prefer:             C.DualStack,
			host:               "dual.example.com",
			dstIP:              v4Cached,
			wantDstIP:          v4Cached,
			wantDefaultLookups: 0,
		},
		{
			name:               "pure ip target is unchanged",
			prefer:             C.IPv6Only,
			host:               "",
			dstIP:              v4Cached,
			wantDstIP:          v4Cached,
			wantDefaultLookups: 0,
		},
		{
			name:   "remote resolver still resolves even when pre-resolved family matches",
			prefer: C.IPv6Only,
			remoteResolver: &stubMasqueResolver{
				records: map[string][]netip.Addr{"dual.example.com": {remoteV6}},
			},
			host:               "dual.example.com",
			dstIP:              v6Cached,
			wantDstIP:          remoteV6,
			wantDefaultLookups: 0,
			wantRemoteLookups:  1,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			defRes := &stubMasqueResolver{records: defaultRecords}
			withStubDefaultResolver(t, defRes)

			m := &Masque{
				Base: NewBase(BaseOption{
					Name:   "masque-test",
					Type:   C.Masque,
					Prefer: tc.prefer,
				}),
			}
			if tc.remoteResolver != nil {
				m.resolver = tc.remoteResolver
			}

			meta := &C.Metadata{
				Host:    tc.host,
				DstIP:   tc.dstIP,
				DstPort: 443,
			}

			err := m.ResolveUDP(context.Background(), meta)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("ResolveUDP() succeeded with DstIP=%s, want error", meta.DstIP)
				}
			} else {
				if err != nil {
					t.Fatalf("ResolveUDP() unexpected error: %v", err)
				}
				if meta.DstIP != tc.wantDstIP {
					t.Fatalf("ResolveUDP() DstIP = %s, want %s", meta.DstIP, tc.wantDstIP)
				}
			}

			if got := defRes.lookupCount(); got != tc.wantDefaultLookups {
				t.Fatalf("default resolver lookups = %d, want %d", got, tc.wantDefaultLookups)
			}
			if tc.remoteResolver != nil {
				if got := tc.remoteResolver.lookupCount(); got != tc.wantRemoteLookups {
					t.Fatalf("remote resolver lookups = %d, want %d", got, tc.wantRemoteLookups)
				}
			}
		})
	}
}
