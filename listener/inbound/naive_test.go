//go:build !no_naive

package inbound_test

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"net/netip"
	"testing"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/listener/inbound"

	"github.com/stretchr/testify/assert"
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

	tunnel.DoTest(t, out)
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
