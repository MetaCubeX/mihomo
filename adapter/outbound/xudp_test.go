package outbound

import (
	"net"
	"net/netip"
	"testing"

	N "github.com/metacubex/mihomo/common/net"
	C "github.com/metacubex/mihomo/constant"

	"github.com/stretchr/testify/require"
)

func TestXUDPGlobalID(t *testing.T) {
	source := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 51823}
	flow := func(kind C.Type, raw net.Addr) *C.Metadata {
		return &C.Metadata{Type: kind, SrcIP: netip.MustParseAddr("192.0.2.1"), SrcPort: 51823, RawSrcAddr: raw}
	}
	first := flow(C.TUNNEL, N.NewCustomAddr("Tunnel", "127.0.0.1:1|192.0.2.1:51823", source))
	second := flow(C.TUNNEL, N.NewCustomAddr("Tunnel", "127.0.0.1:2|192.0.2.1:51823", source))
	require.Equal(t, xudpGlobalID(first), xudpGlobalID(first))
	require.NotEqual(t, xudpGlobalID(first), xudpGlobalID(second))
	// any other inbound keeps the ID of the client address
	require.Equal(t, xudpGlobalID(flow(C.SOCKS5, source)), xudpGlobalID(flow(C.TPROXY, first.RawSrcAddr)))
	require.Zero(t, xudpGlobalID(&C.Metadata{Type: C.TUNNEL, RawSrcAddr: source}))
}
