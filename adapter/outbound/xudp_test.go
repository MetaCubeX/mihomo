package outbound

import (
	"net"
	"net/netip"
	"testing"

	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"

	"github.com/stretchr/testify/require"
)

func TestXUDPGlobalID(t *testing.T) {
	source := netip.MustParseAddrPort("192.0.2.1:51823")
	flow := func(kind C.Type, raw net.Addr) *C.Metadata {
		return &C.Metadata{Type: kind, SrcIP: source.Addr(), SrcPort: source.Port(), RawSrcAddr: raw}
	}
	tunnelFlow := func(listener string) *C.Metadata {
		key := listener + "|" + source.String()
		return flow(C.TUNNEL, N.NewCustomAddr(C.TUNNEL.String(), key, net.UDPAddrFromAddrPort(source)))
	}

	first := tunnelFlow("127.0.0.1:51820")
	id := xudpGlobalID(first)
	require.Equal(t, utils.GlobalID(first.RawSrcAddr.String()), id)
	require.Equal(t, id, xudpGlobalID(tunnelFlow("127.0.0.1:51820")))
	require.NotEqual(t, id, xudpGlobalID(tunnelFlow("127.0.0.1:51821")))

	sourceID := utils.GlobalID(source.String())
	require.Equal(t, sourceID, xudpGlobalID(flow(C.TUNNEL, nil)))
	require.Equal(t, sourceID, xudpGlobalID(flow(C.SOCKS5, net.UDPAddrFromAddrPort(source))))
	require.Equal(t, sourceID, xudpGlobalID(flow(C.TPROXY, first.RawSrcAddr)))
	require.Zero(t, xudpGlobalID(&C.Metadata{Type: C.TUNNEL, RawSrcAddr: first.RawSrcAddr}))
}
