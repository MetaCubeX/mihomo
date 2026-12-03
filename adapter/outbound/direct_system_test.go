package outbound_test

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/adapter/outboundgroup"
	"github.com/metacubex/mihomo/component/proxydialer"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
)

type testResolver struct {
	resolver.Resolver
	ip    netip.Addr
	calls int
	fail  bool
}

func (r *testResolver) Invalid() bool { return true }
func (r *testResolver) LookupIPv4(context.Context, string) ([]netip.Addr, error) {
	r.calls++
	if r.fail {
		return nil, errors.New("system DNS failed")
	}
	return []netip.Addr{r.ip}, nil
}
func (r *testResolver) LookupIP(c context.Context, h string) ([]netip.Addr, error) {
	return r.LookupIPv4(c, h)
}
func (r *testResolver) LookupIPv6(context.Context, string) ([]netip.Addr, error) {
	return nil, resolver.ErrIPNotFound
}

func TestDirectSystemAtActualLeaf(t *testing.T) {
	system := &testResolver{ip: netip.MustParseAddr("127.0.0.1")}
	configured := &testResolver{ip: netip.MustParseAddr("192.0.2.10")}
	oldS, oldD, oldR, old6 := resolver.DirectSystemResolver, resolver.DirectHostResolver, resolver.DefaultResolver, resolver.DisableIPv6
	resolver.DirectSystemResolver, resolver.DirectHostResolver, resolver.DefaultResolver, resolver.DisableIPv6 = system, configured, configured, true
	defer func() {
		resolver.DirectSystemResolver, resolver.DirectHostResolver, resolver.DefaultResolver, resolver.DisableIPv6 = oldS, oldD, oldR, old6
	}()
	direct := adapter.NewProxy(outbound.NewDirect())
	named := adapter.NewProxy(outbound.NewDirectWithOption(outbound.DirectOption{Name: "local-exit"}))
	proxyMap := map[string]C.Proxy{"DIRECT": direct, "local-exit": named, "COMPATIBLE": adapter.NewProxy(outbound.NewCompatible())}
	group, err := outboundgroup.ParseProxyGroup(map[string]any{"name": "inner", "type": "select", "proxies": []string{"local-exit"}}, proxyMap, map[string]P.ProxyProvider{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	proxyMap["inner"] = adapter.NewProxy(group)
	outer, err := outboundgroup.ParseProxyGroup(map[string]any{"name": "outer", "type": "select", "proxies": []string{"inner"}}, proxyMap, map[string]P.ProxyProvider{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			c, e := listener.Accept()
			if e != nil {
				return
			}
			c.Close()
		}
	}()
	port := uint16(listener.Addr().(*net.TCPAddr).Port)
	for _, leaf := range []C.ProxyAdapter{direct, outer} {
		for _, mode := range []C.DNSMode{C.DNSFakeIP, C.DNSMapping} {
			m := (&C.Metadata{Host: "same.example", DstIP: netip.MustParseAddr("192.0.2.10"), DstPort: port, NetWork: C.TCP, DNSMode: mode}).Pure()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			conn, e := leaf.DialContext(ctx, m)
			cancel()
			if e != nil {
				t.Fatal(e)
			}
			conn.Close()
			if m.DstIP.String() != "192.0.2.10" {
				t.Fatal("TCP modified rule metadata")
			}
			m.NetWork = C.UDP
			pc, e := leaf.ListenPacketContext(context.Background(), m)
			if e != nil {
				t.Fatal(e)
			}
			pc.Close()
			if m.DstIP.String() != "127.0.0.1" {
				t.Fatal("UDP reused rule/proxy IP")
			}
		}
	}
	if configured.calls != 0 || system.calls < 8 {
		t.Fatalf("system=%d configured=%d", system.calls, configured.calls)
	}
	// Non-DIRECT COMPATIBLE and base proxy UDP keep the old resolver/result.
	m := &C.Metadata{Host: "same.example", NetWork: C.UDP}
	if err := outbound.NewCompatible().ResolveUDP(context.Background(), m); err != nil || m.DstIP.String() != "192.0.2.10" {
		t.Fatalf("compatible changed: %v %v", m, err)
	}
	before := system.calls
	m = (&C.Metadata{Host: "same.example", DstIP: netip.MustParseAddr("192.0.2.10"), DNSMode: C.DNSMapping}).Pure()
	if err := outbound.NewBase(outbound.BaseOption{}).ResolveUDP(context.Background(), m); err != nil || system.calls != before {
		t.Fatal("proxy entered system resolver")
	}
	// Fail closed, even if the old resolved IP is available.
	system.fail = true
	if err := outbound.NewDirect().ResolveUDP(context.Background(), &C.Metadata{Host: "same.example", DstIP: netip.MustParseAddr("192.0.2.10")}); err == nil {
		t.Fatal("silently reused old IP on system DNS failure")
	}
	// Literal addresses do not need DNS at all.
	configured.ip = netip.MustParseAddr("127.0.0.1")
	before = system.calls
	underlay, err := proxydialer.New(direct, false).DialContext(context.Background(), "tcp", net.JoinHostPort("proxy-server.example", strconv.Itoa(int(port))))
	if err != nil {
		t.Fatal(err)
	}
	underlay.Close()
	if system.calls != before {
		t.Fatal("proxy underlay used system DNS")
	}
	resolver.DirectSystemResolver = nil
	if err := outbound.NewDirect().ResolveUDP(context.Background(), &C.Metadata{DstIP: netip.MustParseAddr("127.0.0.1")}); err != nil {
		t.Fatal(err)
	}
}
