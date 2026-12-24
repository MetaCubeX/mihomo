package inbound_test

import (
	"strings"
	"testing"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/listener/inbound"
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
