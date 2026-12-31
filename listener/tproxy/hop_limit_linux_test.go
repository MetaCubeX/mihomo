package tproxy

import (
	"net"
	"net/netip"
	"syscall"
	"testing"

	C "github.com/metacubex/mihomo/constant"
)

func TestReplyHopLimit(t *testing.T) {
	for _, o := range []struct{ family, level, option int }{
		{syscall.AF_INET, syscall.IPPROTO_IP, syscall.IP_TTL},
		{syscall.AF_INET6, syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS},
	} {
		fd, err := syscall.Socket(o.family, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer syscall.Close(fd)
		get := func() int {
			t.Helper()
			v, err := syscall.GetsockoptInt(fd, o.level, o.option)
			if err != nil {
				t.Fatal(err)
			}
			return v
		}
		initial := get()
		for _, n := range []uint8{0, 1, 64, 254, 255} {
			opt := UDPOptions{ReplyHopLimit: n}
			if err := opt.setReplyHopLimit(fd, o.family); err != nil {
				t.Fatal(err)
			}
			want := int(n)
			if n == 0 {
				want = initial
			}
			if got := get(); got != want {
				t.Fatalf("family %d got %d, want %d", o.family, got, want)
			}
		}
	}
	if err := (UDPOptions{ReplyHopLimit: 1}).setReplyHopLimit(-1, syscall.AF_INET); err == nil {
		t.Fatal("socket failure ignored")
	}
}

type hopTunnel struct {
	C.Tunnel
	adapter  C.PacketAdapter
	replyKey string
}

func (h *hopTunnel) HandleUDPPacket(p C.UDPPacket, m *C.Metadata) {
	h.adapter = C.NewPacketAdapter(p, m)
	h.replyKey = p.(*packet).localKey()
}

type hopSocket struct{ net.PacketConn }

func (hopSocket) LocalAddr() net.Addr { return &net.UDPAddr{IP: net.IPv6loopback, Port: 9000} }

func TestReplyHopLimitAssociations(t *testing.T) {
	src := netip.MustParseAddrPort("[2001:db8::1]:8800")
	dst := netip.MustParseAddrPort("[2001:db8::2]:443")
	keys := map[string]bool{}
	for _, n := range []uint8{0, 1, 64, 255} {
		h := new(hopTunnel)
		opt := UDPOptions{ReplyHopLimit: n}
		opt.handlePacketConn(hopSocket{}, h, nil, src, dst)
		key := h.adapter.Key()
		dial := h.adapter.Metadata().Clone()
		dial.DstPort = 8443
		if key != h.replyKey || key != dial.UDPSourceKey() || keys[key] {
			t.Fatalf("inconsistent or reused association for hop limit %d", n)
		}
		if dial.SourceAddress() != src.String() || (n == 0 && key != src.String()) {
			t.Fatal("source address or default association changed")
		}
		keys[key] = true
	}
}
