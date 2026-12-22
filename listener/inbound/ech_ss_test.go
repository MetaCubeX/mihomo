package inbound_test

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/inbound"
)

// Shadowsocks over its WebSocket plugins is dialed again like every other node after the server
// has rejected its ECH config, with and without early data.
func TestInboundShadowSocksPlugin_ECHRetry(t *testing.T) {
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
	address := netip.MustParseAddrPort(in.Address())
	for _, plugin := range []string{"v2ray-plugin", "gost-plugin"} {
		for _, path := range []string{"/ws", "/ws?ed=2048"} {
			for name, echOpts := range map[string]map[string]any{
				"stale":  {"enable": true, "config": newECHStaleConfig(t)},
				"no-DNS": {"enable": true, "query-server-name": "ech.invalid", "public-name": echPublicSni},
			} {
				t.Run(plugin+path+"/"+name, func(t *testing.T) {
					node, err := outbound.NewShadowSocks(outbound.ShadowSocksOption{
						Name: "ss", Server: address.Addr().String(), Port: int(address.Port()),
						Cipher: "aes-128-gcm", Password: "password", Plugin: plugin,
						PluginOpts: map[string]any{
							"mode": "websocket", "tls": true, "host": "example.org", "path": path, "mux": false,
							"fingerprint": tlsFingerprint, "ech-opts": echOpts,
						},
					})
					if err != nil {
						t.Fatal(err)
					}
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer cancel()
					conn, err := adapter.NewProxy(node).DialContext(ctx, &C.Metadata{NetWork: C.TCP, Host: "example.com", DstPort: 80})
					if err != nil {
						t.Fatal(err)
					}
					defer conn.Close()
					if path == "/ws" {
						return // the handshakes were made by the dial
					}
					// They are made by the first write. There is no Shadowsocks server behind it: later
					// ones can fail since the listener closes the connection.
					if _, err = conn.Write([]byte("data")); err != nil {
						t.Fatal(err)
					}
				})
			}
		}
	}
}
