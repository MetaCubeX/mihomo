package inbound_test

import (
	"context"
	"net"
	"strings"
	"testing"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/component/ech"
	"github.com/metacubex/mihomo/listener/inbound"
	"github.com/metacubex/mihomo/transport/gost"
	v2rayObfs "github.com/metacubex/mihomo/transport/v2ray-plugin"
)

// With WebSocket early data the TLS handshake is only made at the first write: the first
// connection must still succeed after the server has changed its ECH key.
func TestInboundWssEarlyData_ECHRetry(t *testing.T) {
	for _, clientFingerprint := range []string{"", "chrome"} {
		clientFingerprint := clientFingerprint
		name := "tls"
		if clientFingerprint != "" {
			name = "utls"
		}
		for _, path := range []string{"/ws", "/ws?ed=2048"} {
			wsOpts := outbound.WSOptions{Path: path}
			variant := name + "/ed-in-path"
			if path == "/ws" {
				wsOpts.MaxEarlyData = 2048
				wsOpts.EarlyDataHeaderName = "Sec-WebSocket-Protocol"
				variant = name + "/max-early-data"
			}
			t.Run("vless/"+variant, func(t *testing.T) {
				testInboundVless(t, inbound.VlessOption{
					Certificate: tlsCertificate, PrivateKey: tlsPrivateKey, EchKey: echKeyPem, WsPath: "/ws",
				}, outbound.VlessOption{
					TLS: true, Fingerprint: tlsFingerprint, ClientFingerprint: clientFingerprint, Network: "ws", WSOpts: wsOpts,
					ECHOpts: outbound.ECHOptions{Enable: true, Config: newECHStaleConfig(t)},
				})
			})
			t.Run("vmess/"+variant, func(t *testing.T) {
				testInboundVMess(t, inbound.VmessOption{
					Certificate: tlsCertificate, PrivateKey: tlsPrivateKey, EchKey: echKeyPem, WsPath: "/ws",
				}, outbound.VmessOption{
					TLS: true, Fingerprint: tlsFingerprint, ClientFingerprint: clientFingerprint, Network: "ws", WSOpts: wsOpts,
					ECHOpts: outbound.ECHOptions{Enable: true, Config: newECHStaleConfig(t)},
				})
			})
			t.Run("trojan/"+variant, func(t *testing.T) {
				testInboundTrojan(t, inbound.TrojanOption{
					Certificate: tlsCertificate, PrivateKey: tlsPrivateKey, EchKey: echKeyPem, WsPath: "/ws",
				}, outbound.TrojanOption{
					Fingerprint: tlsFingerprint, ClientFingerprint: clientFingerprint, Network: "ws", WSOpts: wsOpts,
					ECHOpts: outbound.ECHOptions{Enable: true, Config: newECHStaleConfig(t)},
				})
			})
		}
	}
}

// With xhttp download-settings the upload connection is made after the dial has returned: the
// first connection must still succeed if only the ECH config for uploads is outdated.
func TestInboundVlessXHTTP_UploadECHRetry(t *testing.T) {
	for _, mode := range []string{"stream-up", "packet-up"} {
		for _, alpn := range []string{"h2", "http/1.1"} {
			mode, alpn := mode, alpn
			t.Run(mode+"/"+strings.ReplaceAll(alpn, "/", ""), func(t *testing.T) {
				inboundOptions := inbound.VlessOption{
					Certificate: tlsCertificate, PrivateKey: tlsPrivateKey, EchKey: echKeyPem,
					XHTTPConfig: inbound.XHTTPConfig{Path: "/vless-xhttp", Host: "example.com", Mode: mode},
				}
				outboundOptions := outbound.VlessOption{
					TLS: true, Fingerprint: tlsFingerprint, ServerName: "example.org", Network: "xhttp", ALPN: []string{alpn},
					ECHOpts: outbound.ECHOptions{Enable: true, Config: newECHStaleConfig(t)},
					XHTTPOpts: outbound.XHTTPOptions{
						Path: "/vless-xhttp", Host: "example.com", Mode: mode,
						DownloadSettings: &outbound.XHTTPDownloadSettings{
							ECHOpts: &outbound.ECHOptions{Enable: true, Config: echConfigBase64},
						},
					},
				}
				testInboundVless(t, inboundOptions, outboundOptions)
			})
		}
	}
}

// The WebSocket plugins of Shadowsocks take early data from the path too.
func TestInboundWsPluginEarlyData_ECHRetry(t *testing.T) {
	in, err := inbound.NewVless(&inbound.VlessOption{
		BaseOption:  inbound.BaseOption{NameStr: "vless_inbound", Listen: "127.0.0.1", Port: "0"},
		Users:       []inbound.VlessUser{{Username: "test", UUID: userUUID}},
		Certificate: tlsCertificate, PrivateKey: tlsPrivateKey, EchKey: echKeyPem, WsPath: "/ws",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = in.Listen(NewHttpTestTunnel()); err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	address := in.Address()
	host, port, _ := net.SplitHostPort(address)
	dials := 0
	dial := func(ctx context.Context) (net.Conn, error) {
		dials++
		return (&net.Dialer{}).DialContext(ctx, "tcp", address)
	}
	echConfig := func() *ech.Config {
		config, err := (outbound.ECHOptions{Enable: true, Config: newECHStaleConfig(t)}).Parse(address)
		if err != nil {
			t.Fatal(err)
		}
		return config
	}
	for name, connect := range map[string]func(conn net.Conn) (net.Conn, error){
		"v2ray-plugin": func(conn net.Conn) (net.Conn, error) {
			return v2rayObfs.NewV2rayObfs(context.Background(), conn, &v2rayObfs.Option{
				Host: host, Port: port, Path: "/ws?ed=2048", TLS: true, Fingerprint: tlsFingerprint, ECHConfig: echConfig(),
			}, dial)
		},
		"gost-plugin": func(conn net.Conn) (net.Conn, error) {
			return gost.NewGostWebsocket(context.Background(), conn, &gost.Option{
				Host: host, Port: port, Path: "/ws?ed=2048", TLS: true, Fingerprint: tlsFingerprint, ECHConfig: echConfig(),
			}, dial)
		},
	} {
		t.Run(name, func(t *testing.T) {
			dials = 0
			conn, err := dial(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if conn, err = connect(conn); err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if _, err = conn.Write([]byte("early data")); err != nil { // makes the handshakes
				t.Fatal(err)
			}
			if dials != 2 {
				t.Fatalf("%d dials, want 2", dials)
			}
		})
	}
}
