package dns

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	D "github.com/miekg/dns"
)

const systemFixture = `DNS configuration
resolver #1
  search domain[0] : home.test
  nameserver[0] : 192.0.2.53
resolver #2
  domain : corp.test
  nameserver[0] : 10.1.0.53
  if_index : 5 (utun9)
  order : 100200
resolver #3
  domain : local
  options : mdns
  order : 300000
DNS configuration (for scoped queries)
resolver #1
  nameserver[0] : 198.51.100.53
  if_index : 8 (en8)
`

func TestSystemDNSSelection(t *testing.T) {
	s, err := parseSystemDNS(systemFixture, "en7")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		host, server, iface string
		mdns                bool
	}{
		{"mp.weixin.qq.com.", "192.0.2.53", "en7", false},
		{"a.corp.test.", "10.1.0.53", "utun9", false},
		{"notcorp.test.", "192.0.2.53", "en7", false},
		{"printer.local.", "", "en7", true},
	} {
		r, err := s.route(tc.host)
		if err != nil {
			t.Fatal(err)
		}
		if r.iface != tc.iface || r.mdns != tc.mdns || !tc.mdns && r.servers[0] != tc.server {
			t.Fatalf("%s: %+v", tc.host, r)
		}
	}
	if len(s.resolvers) != 3 || len(s.search) != 1 {
		t.Fatalf("bad snapshot: %+v", s)
	}
	if _, err := parseSystemDNS("No DNS configuration available", "en7"); err == nil {
		t.Fatal("accepted missing DNS")
	}
}

type countingDNS struct {
	calls atomic.Int32
	ip    string
}

func (c *countingDNS) Address() string  { return "test" }
func (c *countingDNS) ResetConnection() {}
func (c *countingDNS) ExchangeContext(_ context.Context, q *D.Msg) (*D.Msg, error) {
	c.calls.Add(1)
	answer := new(D.Msg)
	answer.SetReply(q)
	rr, _ := D.NewRR(q.Question[0].Name + " 60 IN A " + c.ip)
	answer.Answer = []D.RR{rr}
	return answer, nil
}

func TestDirectSystemCacheIsolationAndNetworkChange(t *testing.T) {
	ctx := context.Background()
	snapshot := systemDNSSnapshot{key: "network-a"}
	r := NewDirectSystemResolver(false, "utun1024").(*directSystemResolver)
	r.readSnapshot = func(context.Context) (systemDNSSnapshot, error) { return snapshot, nil }
	configured := &countingDNS{ip: "192.0.2.10"}
	proxy := &Resolver{main: []dnsClient{configured}, cache: (Config{}).newCache()}
	if _, err := proxy.LookupIPv4(ctx, "same.example"); err != nil {
		t.Fatal(err)
	}
	rr, _, err := r.get(ctx)
	if err != nil {
		t.Fatal(err)
	}
	system := &countingDNS{ip: "192.0.2.20"}
	rr.main = []dnsClient{system}
	for i := 0; i < 2; i++ {
		ips, err := r.LookupIPv4(ctx, "same.example")
		if err != nil || ips[0].String() != "192.0.2.20" {
			t.Fatalf("ips=%v err=%v", ips, err)
		}
	}
	if system.calls.Load() != 1 || configured.calls.Load() != 1 {
		t.Fatal("cache miss or cache crossed paths")
	}
	snapshot.key = "network-b"
	next, _, err := r.get(ctx)
	if err != nil || next == rr {
		t.Fatal("network reused cache")
	}
	next.main = []dnsClient{&countingDNS{ip: "192.0.2.30"}}
	ips, err := r.LookupIPv4(ctx, "same.example")
	if err != nil || ips[0].String() != "192.0.2.30" {
		t.Fatalf("ips=%v err=%v", ips, err)
	}
	r.readSnapshot = func(context.Context) (systemDNSSnapshot, error) { return snapshot, errors.New("offline") }
	if _, err := r.LookupIPv4(ctx, "same.example"); err == nil {
		t.Fatal("used stale cache after config read failed")
	}
}

func TestDirectSystemRejectsLoopAndFallback(t *testing.T) {
	q := new(D.Msg)
	q.SetQuestion("example.test.", D.TypeA)
	for _, tc := range []struct {
		name, server, iface, tun string
		local                    []netip.Addr
	}{
		{"loopback", "127.0.0.1", "en7", "", nil},
		{"no servers", "", "en7", "", nil},
		{"own TUN", "192.0.2.53", "utun1024", "utun1024", nil},
		{"unknown egress", "192.0.2.53", "", "", nil},
		{"local listener", "192.0.2.53", "en7", "", []netip.Addr{netip.MustParseAddr("192.0.2.53")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			route := systemDNSRoute{primary: true, iface: tc.iface}
			if tc.server != "" {
				route.servers = []string{tc.server}
			}
			client := directSystemClient{snapshot: systemDNSSnapshot{resolvers: []systemDNSRoute{route}, localAddresses: tc.local}, tunDevice: tc.tun}
			if _, err := client.ExchangeContext(context.Background(), q); err == nil {
				t.Fatal("unsafe path accepted")
			}
		})
	}
	if _, err := dialSystemDNS(context.Background(), "udp", "192.0.2.53:53", "missing-interface-xyz"); err == nil {
		t.Fatal("binding failure silently fell back")
	}
}

func TestBoundDNSTCPFallbackAndCancellation(t *testing.T) {
	// A local LAN endpoint exercises both real bound transports without external DNS.
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	var name, address string
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := iface.Addrs()
		for _, a := range addrs {
			p, e := netip.ParsePrefix(a.String())
			if e == nil && p.Addr().Is4() && !p.Addr().IsLinkLocalUnicast() {
				name, address = iface.Name, p.Addr().String()
				break
			}
		}
		if name != "" {
			break
		}
	}
	if name == "" {
		t.Skip("no active IPv4 interface")
	}
	tcp, err := net.Listen("tcp4", net.JoinHostPort(address, "0"))
	if err != nil {
		t.Fatal(err)
	}
	udp, err := net.ListenPacket("udp4", tcp.Addr().String())
	if err != nil {
		tcp.Close()
		t.Fatal(err)
	}
	var tcpCalls, udpCalls atomic.Int32
	handler := D.HandlerFunc(func(w D.ResponseWriter, q *D.Msg) {
		m := new(D.Msg)
		m.SetReply(q)
		if _, ok := w.RemoteAddr().(*net.UDPAddr); ok {
			udpCalls.Add(1)
			m.Truncated = true
		} else {
			tcpCalls.Add(1)
			rr, _ := D.NewRR("bound.example. 60 IN A 192.0.2.80")
			m.Answer = []D.RR{rr}
		}
		_ = w.WriteMsg(m)
	})
	tcpServer := &D.Server{Listener: tcp, Handler: handler}
	udpServer := &D.Server{PacketConn: udp, Handler: handler}
	go tcpServer.ActivateAndServe()
	go udpServer.ActivateAndServe()
	defer tcpServer.Shutdown()
	defer udpServer.Shutdown()
	q := new(D.Msg)
	q.SetQuestion("bound.example.", D.TypeA)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	answer, err := exchangeBoundDNS(ctx, q, tcp.Addr().String(), name)
	if err != nil {
		t.Fatal(err)
	}
	if answer.Truncated || len(answer.Answer) != 1 || tcpCalls.Load() != 1 || udpCalls.Load() != 1 {
		t.Fatalf("incorrect TCP fallback: %v", answer)
	}
	cancel()
	if _, err := exchangeBoundDNS(ctx, q, tcp.Addr().String(), name); err == nil {
		t.Fatal("ignored cancellation")
	}
}
