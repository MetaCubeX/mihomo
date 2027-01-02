// No sockets, kernel privileges, DNS queries, NAT entries or secrets.
package tproxy

import (
	"net"
	"net/netip"
	"testing"

	C "github.com/metacubex/mihomo/constant"
)

type probeSocket struct {
	net.PacketConn
	addr netip.AddrPort
}

func (s probeSocket) LocalAddr() net.Addr { return net.UDPAddrFromAddrPort(s.addr) }

type probeNAT struct {
	C.NatTable
	sender, peer string
}

func (p *probeNAT) GetForLocalConn(sender, peer string) *net.UDPConn {
	p.sender, p.peer = sender, peer
	// Report a hit so that no real socket can be created. Its write must fail.
	return new(net.UDPConn)
}

type probeTunnel struct {
	C.Tunnel
	nat    probeNAT
	packet C.PacketAdapter
}

func (p *probeTunnel) NatTable() C.NatTable { return &p.nat }
func (p *probeTunnel) HandleUDPPacket(packet C.UDPPacket, metadata *C.Metadata) {
	p.packet = C.NewPacketAdapter(packet, metadata)
}

func association(t *testing.T, source, target netip.AddrPort) string {
	t.Helper()
	p := new(probeTunnel)
	handlePacketConn(probeSocket{addr: source}, p, nil, source, target)
	packet := p.packet
	if packet == nil || packet.Metadata().SourceAddrPort() != source ||
		packet.LocalAddr().String() != source.String() || packet.Metadata().AddrPort() != target {
		t.Fatal("packet metadata changed")
	}
	key := packet.Key()
	// Dialing uses a copy. Even a change across the port-53 boundary
	// must leave the outbound association aligned with the sender.
	dial := packet.Metadata().Clone()
	dial.DstPort = 53
	if target.Port() == 53 {
		dial.DstPort = 443
	}
	if dial.Pure().UDPSourceKey() != key {
		t.Fatal("outbound association changed after destination rewrite")
	}
	// A reply may be from a different endpoint. The original sender key
	// must be used for both lookups, independent of the actual reply port.
	for _, port := range []uint16{53, 443} {
		peer := netip.AddrPortFrom(target.Addr(), port)
		p.nat.sender, p.nat.peer = "", ""
		_, err := packet.WriteBack([]byte{1}, net.UDPAddrFromAddrPort(peer))
		if err == nil || key == "" || p.nat.sender != key || p.nat.peer != peer.String() {
			t.Fatal("write-back selected the wrong NAT entry")
		}
	}
	return key
}

var probePairs = [][3]string{
	{"192.0.2.1", "192.0.2.2", "198.51.100.1"},
	{"2001:db8::1", "2001:db8::2", "2001:db8:1::1"},
}

func TestTransparentUDPCompatibility(t *testing.T) {
	for _, pair := range probePairs {
		addr := func(index int, port uint16) netip.AddrPort {
			return netip.AddrPortFrom(netip.MustParseAddr(pair[index]), port)
		}
		src := addr(0, 32001)
		dns := association(t, src, addr(1, 53))
		for _, dest := range []int{1, 2} {
			for _, port := range []uint16{53, 443, 3478, 5353, 65535} {
				key := association(t, src, addr(dest, port))
				if (port == 53 && key != dns) || (port != 53 && key != src.String()) {
					t.Fatal("association within a class changed")
				}
				for _, other := range []netip.AddrPort{addr(1, 32001), addr(0, 32002)} {
					if association(t, other, addr(dest, port)) == key {
						t.Fatal("different sources merged")
					}
				}
			}
		}
	}
}

func TestTransparentUDPDNSIsolation(t *testing.T) {
	for _, pair := range probePairs {
		src := netip.AddrPortFrom(netip.MustParseAddr(pair[0]), 32001)
		dst := netip.MustParseAddr(pair[1])
		if association(t, src, netip.AddrPortFrom(dst, 53)) == association(t, src, netip.AddrPortFrom(dst, 443)) {
			t.Error("DNS shares the data sender")
		}
	}
}
