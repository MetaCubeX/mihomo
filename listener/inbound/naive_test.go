//go:build !no_naive

package inbound_test

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/inbound"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testInboundNaive(t *testing.T, inboundOptions inbound.NaiveOption, outboundOptions outbound.NaiveOption) {
	t.Parallel()
	inboundOptions.BaseOption = inbound.BaseOption{
		NameStr: "naive_inbound",
		Listen:  "127.0.0.1",
		Port:    "0",
	}
	inboundOptions.Users = []inbound.AuthUser{{Username: "test", Password: userUUID}}
	in, err := inbound.NewNaive(&inboundOptions)
	if !assert.NoError(t, err) {
		return
	}

	tunnel := NewHttpTestTunnel()
	defer tunnel.Close()
	tunnel.HandleUDPPacketFn = func(packet C.UDPPacket, metadata *C.Metadata) {
		defer packet.Drop()
		assert.Equal(t, C.NAIVE, metadata.Type)
		assert.Equal(t, C.UDP, metadata.NetWork)
		assert.Equal(t, "test", metadata.InUser)
		assert.Equal(t, "naive_inbound", metadata.InName)
		_, err := packet.WriteBack(packet.Data(), metadata.UDPAddr())
		assert.NoError(t, err)
	}

	err = in.Listen(tunnel)
	if !assert.NoError(t, err) {
		return
	}
	defer in.Close()

	addrPort, err := netip.ParseAddrPort(in.Address())
	if !assert.NoError(t, err) {
		return
	}

	outboundOptions.Name = "naive_outbound"
	outboundOptions.Server = addrPort.Addr().String()
	outboundOptions.Port = int(addrPort.Port())
	outboundOptions.UserName = "test"
	outboundOptions.Password = userUUID
	outboundOptions.DialerForAPI = tunnel.NewDialer()
	outboundOptions.TunnelForAPI = tunnel

	out, err := outbound.NewNaive(outboundOptions)
	if !assert.NoError(t, err) {
		return
	}
	defer out.Close()

	assert.False(t, out.SupportUDP())
	assert.False(t, out.SupportUOT())
	tunnel.DoTest(t, out)

	for _, tc := range []struct {
		name    string
		udp     bool
		version int
	}{
		{"default", true, 0},
		{"v1", true, 1},
		{"v2", true, 2},
		{"udp-disabled", false, 0},
	} {
		t.Run("UoT/"+tc.name, func(t *testing.T) {
			options := outboundOptions
			options.UDP = tc.udp
			options.UDPOverTCP = true
			options.UDPOverTCPVersion = tc.version
			proxy, err := outbound.NewNaive(options)
			require.NoError(t, err)
			defer proxy.Close()
			require.Equal(t, tc.udp, proxy.SupportUDP())
			require.True(t, proxy.SupportUOT())

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			pc, err := proxy.ListenPacketContext(ctx, &C.Metadata{NetWork: C.UDP, DstIP: remoteAddr, DstPort: 53})
			require.NoError(t, err)
			defer pc.Close()
			require.NoError(t, pc.SetDeadline(time.Now().Add(10*time.Second)))

			// Alternate destinations on one stream across the padding boundary.
			targets := []netip.AddrPort{netip.AddrPortFrom(remoteAddr, 53), netip.MustParseAddrPort("[2001:db8::1]:443")}
			buf := make([]byte, 2048)
			for i := 0; i < 10; i++ {
				target := net.UDPAddrFromAddrPort(targets[i%len(targets)])
				payload := httpData[:1200+i]
				n, err := pc.WriteTo(payload, target)
				require.NoError(t, err)
				assert.Equal(t, len(payload), n)
				n, from, err := pc.ReadFrom(buf)
				require.NoError(t, err)
				assert.Equal(t, target.String(), from.String())
				assert.Equal(t, payload, buf[:n])
			}
		})
	}
}

func testInboundNaiveTLS(t *testing.T, quic bool) {
	// Naive verifies the proxy hostname even with a custom CA. Reissue the
	// shared test certificate with a DNS name, keeping the same key.
	cert, err := x509.ParseCertificate(tlsConfigCert.Certificate[0])
	if !assert.NoError(t, err) {
		return
	}
	cert.DNSNames = []string{"proxy.example"}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, cert.PublicKey, tlsConfigCert.PrivateKey)
	if !assert.NoError(t, err) {
		return
	}
	inboundOptions := inbound.NaiveOption{
		Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		PrivateKey:  tlsPrivateKey,
	}
	outboundOptions := outbound.NaiveOption{
		Protocol: "https",
		SNI:      cert.DNSNames[0],
		CA:       inboundOptions.Certificate,
	}
	if quic {
		inboundOptions.Network = []string{"udp"}
		inboundOptions.CongestionController = "bbr"
		outboundOptions.Protocol = "quic"
	}
	testInboundNaive(t, inboundOptions, outboundOptions)
	t.Run("ECH", func(t *testing.T) {
		inboundOptions := inboundOptions
		outboundOptions := outboundOptions
		inboundOptions.EchKey = echKeyPem
		outboundOptions.ECHOpts = outbound.ECHOptions{
			Enable: true,
			Config: echConfigBase64,
		}
		testInboundNaive(t, inboundOptions, outboundOptions)
	})
}

func TestInboundNaive_HTTP(t *testing.T) {
	testInboundNaive(t, inbound.NaiveOption{}, outbound.NaiveOption{Protocol: "http"})
}

func TestInboundNaive_H2(t *testing.T) {
	testInboundNaiveTLS(t, false)
}

func TestInboundNaive_QUIC(t *testing.T) {
	testInboundNaiveTLS(t, true)
}
