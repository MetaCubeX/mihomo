package inbound_test

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/inbound"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testInboundTsubasa(t *testing.T, inboundOptions inbound.TsubasaOption, outboundOptions outbound.TsubasaOption) {
	t.Parallel()
	inboundOptions.NameStr = "tsubasa_inbound"
	inboundOptions.Listen = "127.0.0.1"
	if inboundOptions.Port == "" {
		inboundOptions.Port = "0"
	}
	if len(inboundOptions.Users) == 0 {
		inboundOptions.Password = userUUID
	}
	in, err := inbound.NewTsubasa(&inboundOptions)
	if !assert.NoError(t, err) {
		return
	}

	tunnel := NewHttpTestTunnel()
	defer tunnel.Close()
	var sampled atomic.Bool
	tunnel.HandleUDPPacketFn = func(packet C.UDPPacket, metadata *C.Metadata) {
		if metadata.Type == C.INNER {
			site := inboundOptions.LookSite
			if site == "" || site == "auto" {
				site = net.JoinHostPort(outboundOptions.LookName, "443")
			}
			assert.Equal(t, site, metadata.RemoteAddress())
			sampled.Store(true)
			packet.Drop()
			return
		}
		assert.Equal(t, C.TSUBASA, metadata.Type)
		assert.Equal(t, C.UDP, metadata.NetWork)
		assert.Equal(t, "tsubasa_inbound", metadata.InName)
		if len(inboundOptions.Users) > 0 {
			assert.Equal(t, "test", metadata.InUser)
		}
		// The NAT table can write back after releasing the original packet.
		data := bytes.Clone(packet.Data())
		packet.Drop()
		_, err := packet.WriteBack(data, metadata.UDPAddr())
		assert.NoError(t, err)
	}

	err = in.Listen(tunnel)
	if !assert.NoError(t, err) {
		return
	}
	defer in.Close()

	address, _, _ := strings.Cut(in.Address(), ",")
	addrPort, err := netip.ParseAddrPort(address)
	if !assert.NoError(t, err) {
		return
	}

	outboundOptions.Name = "tsubasa_outbound"
	outboundOptions.Server = addrPort.Addr().String()
	outboundOptions.Port = int(addrPort.Port())
	outboundOptions.Password = userUUID
	outboundOptions.UDP = true
	outboundOptions.DialerForAPI = tunnel.NewDialer()
	outboundOptions.TunnelForAPI = tunnel

	out, err := outbound.NewTsubasa(outboundOptions)
	if !assert.NoError(t, err) {
		return
	}
	defer out.Close()

	assert.True(t, out.SupportUDP())
	tunnel.DoTest(t, out)
	if outboundOptions.Look == "quic" && inboundOptions.LookSite != "none" {
		assert.Eventually(t, sampled.Load, time.Second, time.Millisecond)
	}

	t.Run("UDP", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		metadata := &C.Metadata{NetWork: C.UDP, DstIP: remoteAddr, DstPort: 53}
		pc, err := out.ListenPacketContext(ctx, metadata)
		require.NoError(t, err)
		defer pc.Close()
		require.NoError(t, pc.SetDeadline(time.Now().Add(10*time.Second)))

		large := bytes.Clone(httpData[:32<<10])
		large[0] = 0 // Avoid the QUIC MTU probe filter when testing fragmentation.
		for _, tc := range []struct {
			target  netip.AddrPort
			payload []byte
		}{
			{metadata.AddrPort(), httpData[:1200]},
			{netip.MustParseAddrPort("[2001:db8::1]:443"), large},
		} {
			n, err := pc.WriteTo(tc.payload, net.UDPAddrFromAddrPort(tc.target))
			require.NoError(t, err)
			assert.Equal(t, len(tc.payload), n)
			data, put, from, err := pc.WaitReadFrom()
			require.NoError(t, err)
			assert.Equal(t, tc.target.String(), from.String())
			assert.Equal(t, tc.payload, data)
			if put != nil {
				put()
			}
		}
	})
}

func TestInboundTsubasa_Basic(t *testing.T) {
	testInboundTsubasa(t, inbound.TsubasaOption{}, outbound.TsubasaOption{})
}

func TestInboundTsubasa_Users(t *testing.T) {
	testInboundTsubasa(t, inbound.TsubasaOption{
		Users: map[string]string{"test": userUUID},
	}, outbound.TsubasaOption{})
}

func TestInboundTsubasa_Multipath(t *testing.T) {
	inboundOptions := inbound.TsubasaOption{
		BaseOption: inbound.BaseOption{Port: "0,0,0,0"},
	}
	testInboundTsubasa(t, inboundOptions, outbound.TsubasaOption{Paths: 3})
}

func TestInboundTsubasa_Obfs(t *testing.T) {
	testInboundTsubasa(t, inbound.TsubasaOption{}, outbound.TsubasaOption{
		Obfs:     true,
		Autotune: "5m",
	})
}

func TestInboundTsubasa_ObfsTLS(t *testing.T) {
	testInboundTsubasa(t, inbound.TsubasaOption{ObfsPrefix: "tls"}, outbound.TsubasaOption{
		Obfs:       true,
		ObfsPrefix: "tls",
	})
}

func TestInboundTsubasa_QUIC(t *testing.T) {
	testInboundTsubasa(t, inbound.TsubasaOption{FEC: true, LookSite: "cover.example:8443"}, outbound.TsubasaOption{
		FEC:      true,
		Look:     "quic",
		LookName: "example.org",
	})
}

func TestInboundTsubasa_QUICAuto(t *testing.T) {
	testInboundTsubasa(t, inbound.TsubasaOption{LookSite: "auto"}, outbound.TsubasaOption{
		Look:     "quic",
		LookName: "cover.example",
	})
}
