package tunnel_test

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/rules"
	"github.com/metacubex/mihomo/tunnel"
)

var ports atomic.Int32

// exit is an outbound that notes what leaves by it and echoes it back.
type exit struct {
	*outbound.Base
	left   chan string
	opened chan *C.Metadata
	done   chan struct{}
}

func (e *exit) ListenPacketContext(_ context.Context, m *C.Metadata) (C.PacketConn, error) {
	select {
	case e.opened <- m.Clone():
	default:
	}
	return outbound.NewPacketConn(&exitConn{e: e, echo: make(chan sent, 16), closed: make(chan struct{})}, e), nil
}

type sent struct {
	data string
	to   net.Addr
}

type exitConn struct {
	e      *exit
	echo   chan sent
	closed chan struct{}
	once   sync.Once
}

func (c *exitConn) WriteTo(b []byte, to net.Addr) (int, error) {
	c.e.left <- c.e.Name() + " " + to.String() + " " + string(b)
	c.echo <- sent{string(b), to}
	return len(b), nil
}

func (c *exitConn) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case s := <-c.echo:
		return copy(b, s.data), s.to, nil
	case <-c.e.done:
		return 0, nil, net.ErrClosed
	case <-c.closed:
		return 0, nil, net.ErrClosed
	}
}

func (c *exitConn) Close() error                     { c.once.Do(func() { close(c.closed) }); return nil }
func (c *exitConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (c *exitConn) SetDeadline(time.Time) error      { return nil }
func (c *exitConn) SetReadDeadline(time.Time) error  { return nil }
func (c *exitConn) SetWriteDeadline(time.Time) error { return nil }

type clientPacket struct {
	from net.Addr
	data string
	back chan string
}

func (p *clientPacket) Data() []byte        { return []byte(p.data) }
func (p *clientPacket) Drop()               {}
func (p *clientPacket) LocalAddr() net.Addr { return p.from }
func (p *clientPacket) WriteBack(b []byte, from net.Addr) (int, error) {
	p.back <- from.String() + " " + string(b)
	return len(b), nil
}

// Use fresh source ports because NAT teardown runs asynchronously.
func routed(t *testing.T, lines ...[3]string) (send func(from int, to, data string, input ...string), left, back chan string, opened chan *C.Metadata) {
	t.Helper()
	left, back = make(chan string, 64), make(chan string, 64)
	base := int(ports.Add(10))
	opened = make(chan *C.Metadata, 8)
	done := make(chan struct{})
	all := map[string]C.Proxy{"REJECT": adapter.NewProxy(outbound.NewReject())}
	for _, name := range []string{"plain", "guard"} {
		all[name] = adapter.NewProxy(&exit{outbound.NewBase(outbound.BaseOption{Name: name, UDP: true}), left, opened, done})
	}
	var list []C.Rule
	for _, l := range lines {
		r, err := rules.ParseRule(l[0], l[1], l[2], nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		list = append(list, r)
	}
	oldProxies, oldProviders := tunnel.UpdateProxies(all, nil)
	oldRules, oldSubRules, oldRuleProviders := tunnel.UpdateRules(list, nil, nil)
	previous := tunnel.Status()
	tunnel.OnRunning()
	t.Cleanup(func() {
		close(done)
		tunnel.UpdateProxies(oldProxies, oldProviders)
		tunnel.UpdateRules(oldRules, oldSubRules, oldRuleProviders)
		switch previous {
		case tunnel.Suspend:
			tunnel.OnSuspend()
		case tunnel.Inner:
			tunnel.OnInnerLoading()
		}
	})
	return func(from int, to, data string, input ...string) {
		client := net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr("192.0.2.10"), uint16(base+from)))
		dst := netip.MustParseAddrPort(to)
		tunnel.Tunnel.HandleUDPPacket(&clientPacket{client, data, back}, &C.Metadata{
			NetWork: C.UDP, Type: C.TPROXY, InName: strings.Join(input, ""),
			SrcIP: client.AddrPort().Addr(), SrcPort: client.AddrPort().Port(),
			DstIP: dst.Addr(), DstPort: dst.Port(),
		})
	}, left, back, opened
}

func next(t *testing.T, c chan string, want string) {
	t.Helper()
	select {
	case got := <-c:
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("nothing came, want %q", want)
	}
}

func nothing(t *testing.T, c chan string) {
	t.Helper()
	select {
	case got := <-c:
		t.Fatalf("got %q, want nothing", got)
	case <-time.After(300 * time.Millisecond):
	}
}

// One client socket, destinations of different rules: each goes by its own rule
// whatever came first, and the answers come back from the address asked.
func TestOneSocketEachDestinationByItsRule(t *testing.T) {
	const ordinary, guarded, shut = "198.51.100.1:4000", "203.0.113.1:4000", "203.0.113.200:4000"
	send, left, back, _ := routed(t,
		[3]string{"IP-CIDR", "203.0.113.200/32", "REJECT"},
		[3]string{"IP-CIDR", "203.0.113.0/24", "guard"},
		[3]string{"MATCH", "", "plain"})

	for i, order := range [][]string{{ordinary, guarded, ordinary}, {guarded, ordinary, guarded}} {
		for _, to := range order {
			by := map[string]string{ordinary: "plain", guarded: "guard"}[to]
			send(i, to, "x")
			next(t, left, by+" "+to+" x")
			next(t, back, to+" x")
		}
	}

	send(2, ordinary, "x")
	next(t, left, "plain "+ordinary+" x")
	next(t, back, ordinary+" x")
	send(2, shut, "x")
	nothing(t, left)
	send(2, ordinary, "y")
	next(t, left, "plain "+ordinary+" y")

	send(3, shut, "x")
	nothing(t, left)
	send(3, ordinary, "x")
	next(t, left, "plain "+ordinary+" x")
}

// The port is part of the destination: one address may be ordinary on one port and
// shut on another, and what is shut takes nothing else with it.
func TestOneSocketOneAddressManyPorts(t *testing.T) {
	const open, quic = "198.51.100.1:3478", "198.51.100.1:443"
	send, left, back, _ := routed(t, [3]string{"DST-PORT", "443", "REJECT"}, [3]string{"MATCH", "", "plain"})
	for i := 0; i < 3; i++ {
		send(1, open, "x")
		next(t, left, "plain "+open+" x")
		next(t, back, open+" x")
		send(1, quic, "x")
		nothing(t, left)
	}
}

// One client port heard at two inputs: each keeps to its own rules, though the
// destination is the same.
func TestOneSocketTwoInputs(t *testing.T) {
	const to = "198.51.100.1:4000"
	send, left, _, _ := routed(t, [3]string{"IN-NAME", "strict", "guard"}, [3]string{"MATCH", "", "plain"})
	for i, order := range [][]string{{"common", "strict", "common"}, {"strict", "common", "strict"}} {
		for _, input := range order {
			send(i, to, "x", input)
			next(t, left, map[string]string{"common": "plain", "strict": "guard"}[input]+" "+to+" x")
		}
	}
}

// Peers on one route must keep sharing a socket for NAT traversal, even
// when the number of destinations exceeds the size of the route cache.
func TestOneSocketManyPeers(t *testing.T) {
	send, left, back, opened := routed(t, [3]string{"IP-CIDR", "203.0.113.0/24", "guard"}, [3]string{"MATCH", "", "plain"})

	for i := 0; i < 10000; i++ {
		by, ip := "plain ", netip.AddrFrom4([4]byte{198, 51, 100, byte(i % 250)})
		if i%100 == 0 {
			by, ip = "guard ", netip.MustParseAddr("203.0.113.1")
		}
		to := netip.AddrPortFrom(ip, uint16(1000+i)).String()
		send(1, to, "x")
		next(t, left, by+to+" x")
		next(t, back, to+" x")
	}
	if n := len(opened); n != 2 {
		t.Errorf("%d outgoing sockets for one client socket over two routes, want 2", n)
	}
}

// XUDP interprets a second connection with the same global ID as a reconnect.
// Two listeners may use the same server for different traffic from one socket.
func TestOneSocketXUDPAssociations(t *testing.T) {
	const dst = "198.51.100.1:5000"
	send, left, back, opened := routed(t, [3]string{"MATCH", "", "plain"})
	for _, input := range []string{"a", "b", "a", "b"} {
		send(0, dst, input, input)
		next(t, left, "plain "+dst+" "+input)
		next(t, back, dst+" "+input)
	}
	if len(opened) != 2 {
		t.Fatalf("got %d sessions, want 2", len(opened))
	}
	a, b := <-opened, <-opened
	if a.SourceAddress() != b.SourceAddress() || a.XUDPGlobalID() != utils.GlobalID(a.SourceAddress()) {
		t.Fatal("unexpected source or primary XUDP identity")
	}
	if b.XUDPGlobalID() == a.XUDPGlobalID() || b.XUDPGlobalID() != b.Clone().Pure().XUDPGlobalID() {
		t.Fatal("expected a stable, distinct XUDP identity for the second association")
	}
}

// A rematch can produce a different result, for example after a rule update.
type changingRule struct {
	C.Rule
	calls atomic.Int32
}

func (r *changingRule) Match(m *C.Metadata, helper C.RuleMatchHelper) (bool, string) {
	matched, name := r.Rule.Match(m, helper)
	if matched && r.calls.Add(1) > 1 {
		return true, "plain"
	}
	return matched, name
}

func TestOneSocketMatchesDivertedDestinationOnce(t *testing.T) {
	send, left, back, _ := routed(t, [3]string{"IP-CIDR", "203.0.113.0/24", "guard"}, [3]string{"MATCH", "", "plain"})
	list := tunnel.Rules()
	rule := &changingRule{Rule: list[0]}
	tunnel.UpdateRules([]C.Rule{rule, list[1]}, nil, nil)
	const first, second = "198.51.100.1:4000", "203.0.113.1:4000"
	send(0, first, "x")
	next(t, left, "plain "+first+" x")
	next(t, back, first+" x")
	for i := 0; i < 2; i++ {
		send(0, second, "y")
		next(t, left, "guard "+second+" y")
		next(t, back, second+" y")
	}
	if n := rule.calls.Load(); n != 1 {
		t.Fatalf("matched the same destination %d times", n)
	}
}
