package inbound_test

import (
	"io"
	"net"
	"net/netip"
	"testing"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/component/ech"
	"github.com/metacubex/mihomo/listener/inbound"

	"github.com/metacubex/tls"
	"github.com/stretchr/testify/require"
)

// newCDN is a server like Cloudflare in front of origin: it supports h2, which it selects when it
// rejects ECH since the ClientHello of a browser offers it, whatever the node behind uses.
func newCDN(t *testing.T, origin string) netip.AddrPort {
	config := &tls.Config{Certificates: []tls.Certificate{tlsConfigCert}, NextProtos: []string{"h2", "http/1.1"}}
	require.NoError(t, ech.LoadECHKey(echKeyPem, config))
	listener, err := tls.Listen("tcp", "127.0.0.1:0", config)
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				tlsConn := conn.(*tls.Conn)
				if tlsConn.Handshake() != nil || !tlsConn.ConnectionState().ECHAccepted {
					return
				}
				upstream, err := tls.Dial("tcp", origin, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
				if err != nil {
					return
				}
				defer upstream.Close()
				go func() { _, _ = io.Copy(upstream, conn); _ = upstream.CloseWrite() }()
				_, _ = io.Copy(conn, upstream)
			}()
		}
	}()
	return listener.Addr().(*net.TCPAddr).AddrPort()
}

// WebSocket nodes with a client-fingerprint and no alpn behind a CDN, the usual configuration.
func TestInboundWs_ECHBehindCDN(t *testing.T) {
	tunnel := NewHttpTestTunnel()
	defer tunnel.Close()
	users := []inbound.VlessUser{{Username: "test", UUID: userUUID}}
	vless, err := inbound.NewVless(&inbound.VlessOption{
		BaseOption: inbound.BaseOption{NameStr: "vless_inbound", Listen: "127.0.0.1", Port: "0"},
		Users:      users, Certificate: tlsCertificate, PrivateKey: tlsPrivateKey, WsPath: "/ws",
	})
	require.NoError(t, err)
	require.NoError(t, vless.Listen(tunnel))
	defer vless.Close()
	for _, fingerprint := range []string{"", "chrome", "firefox"} {
		for _, path := range []string{"/ws", "/ws?ed=2048"} {
			for name, echOpts := range map[string]outbound.ECHOptions{
				"valid":  {Enable: true, Config: echConfigBase64},
				"stale":  {Enable: true, Config: newECHStaleConfig(t)},
				"no-DNS": echOptionsNoDNS,
			} {
				t.Run("client-fingerprint="+fingerprint+path+"/"+name, func(t *testing.T) {
					cdn := newCDN(t, vless.Address())
					node, err := outbound.NewVless(outbound.VlessOption{
						BasicOption: outbound.BasicOption{DialerForAPI: tunnel.NewDialer()},
						Name:        "vless_outbound", Server: cdn.Addr().String(), Port: int(cdn.Port()), UUID: userUUID,
						TLS: true, ServerName: "example.org", Fingerprint: tlsFingerprint, ClientFingerprint: fingerprint,
						Network: "ws", WSOpts: outbound.WSOptions{Path: path}, ECHOpts: echOpts,
					})
					require.NoError(t, err)
					defer node.Close()
					tunnel.DoTest(t, node)
				})
			}
		}
	}
}
