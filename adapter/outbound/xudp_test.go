package outbound

import (
	"net/netip"
	"testing"

	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
)

func TestXUDPGlobalID(t *testing.T) {
	m := &C.Metadata{
		Type: C.TPROXY, NetWork: C.UDP,
		SrcIP: netip.MustParseAddr("192.0.2.1"), SrcPort: 32001,
		DstIP: netip.MustParseAddr("192.0.2.2"), DstPort: 53,
	}
	m.RawDstAddr = m.UDPAddr()
	sourceID := utils.GlobalID(m.SourceAddress())
	dnsID := xudpGlobalID(m)
	if dnsID == sourceID {
		t.Fatal("DNS and data share an XUDP session")
	}
	m.DstPort = 443
	if xudpGlobalID(m) != dnsID {
		t.Fatal("rewriting the DNS destination changes the XUDP session")
	}
	m.RawDstAddr = m.UDPAddr()
	m.DstPort = 53
	if xudpGlobalID(m) != sourceID {
		t.Fatal("ordinary TProxy data lost its source ID")
	}
	m.RawDstAddr = m.UDPAddr()
	m.Type = C.SOCKS5
	if xudpGlobalID(m) != sourceID {
		t.Fatal("non-TProxy traffic lost its source ID")
	}
	m.SrcPort = 0
	if xudpGlobalID(m) != [8]byte{} {
		t.Fatal("invalid source should omit the global ID")
	}
}
