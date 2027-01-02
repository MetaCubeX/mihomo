package convert_test

import (
	"encoding/base64"
	"testing"

	"github.com/metacubex/mihomo/adapter"
	. "github.com/metacubex/mihomo/common/convert"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// https://v2.hysteria.network/zh/docs/developers/URI-Scheme/
func TestConvertsV2Ray_normal(t *testing.T) {
	hy2test := "hysteria2://letmein@example.com:8443/?insecure=1&obfs=salamander&obfs-password=gawrgura&pinSHA256=65b3acd7db555768304a16abb6f4366c1a0c0bb5cec81429617f0150d7d66726&sni=real.example.com&up=114&down=514&alpn=h3,h4#hy2test"

	expected := []map[string]interface{}{
		{
			"name":             "hy2test",
			"type":             "hysteria2",
			"server":           "example.com",
			"port":             "8443",
			"sni":              "real.example.com",
			"obfs":             "salamander",
			"obfs-password":    "gawrgura",
			"alpn":             []string{"h3", "h4"},
			"password":         "letmein",
			"up":               "114",
			"down":             "514",
			"skip-cert-verify": true,
			"fingerprint":      "65b3acd7db555768304a16abb6f4366c1a0c0bb5cec81429617f0150d7d66726",
		},
	}

	proxies, err := ConvertsV2Ray([]byte(hy2test))

	assert.Nil(t, err)
	assert.Equal(t, expected, proxies)

	_, err = adapter.ParseProxy(proxies[0])
	assert.NoError(t, err)
}

func TestConvertsV2Ray_hysteria2AuthUserinfo(t *testing.T) {
	tests := []struct {
		name string
		uri  string
		auth string
	}{
		{"escaped password", "hysteria2://test%20%2B%2F%3A%40%23%3F%25@192.0.2.1:443/#hy2", "test +/:@#?%"},
		{"userpass", "hy2://user:pass%20word%2B@192.0.2.1:443/#hy2", "user:pass word+"},
		{"literal percent escape", "hy2://test%252F@192.0.2.1:443/#hy2", "test%2F"},
		{"literal plus", "hy2://test+value@192.0.2.1:443/#hy2", "test+value"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			proxies, err := ConvertsV2Ray([]byte(tc.uri))
			if !assert.NoError(t, err) || !assert.Len(t, proxies, 1) {
				return
			}
			assert.Equal(t, tc.auth, proxies[0]["password"])
			_, err = adapter.ParseProxy(proxies[0])
			assert.NoError(t, err)
		})
	}
}

func TestConvertsV2Ray_socksHTTPUserinfo(t *testing.T) {
	tests := []struct {
		name     string
		uri      string
		typ      string
		username string
		password string
	}{
		{"plain", "socks5://user:pass@192.0.2.1:1080#s", "socks5", "user", "pass"},
		{"escaped password", "socks5://user:p%40ss%2Fw%3Ard@192.0.2.1:1080#s", "socks5", "user", "p@ss/w:rd"},
		{"colon in password", "socks5h://user:pa:ss@192.0.2.1:1080#s", "socks5", "user", "pa:ss"},
		{"escaped username", "socks://us%40er:pass@192.0.2.1:1080#s", "socks5", "us@er", "pass"},
		{"username only", "http://user@192.0.2.1:8080#h", "http", "user", ""},
		{"escaped colon in username only", "socks5://us%3Aer@192.0.2.1:1080#s", "socks5", "us:er", ""},
		{"base64 userpass", "socks5://" + base64.StdEncoding.EncodeToString([]byte("user:pass")) + "@192.0.2.1:1080#s", "socks5", "user", "pass"},
		{"base64 userpass unpadded", "socks5://" + base64.RawStdEncoding.EncodeToString([]byte("user:p@ss")) + "@192.0.2.1:1080#s", "socks5", "user", "p@ss"},
		{"base64 empty auth", "socks5://Og==@192.0.2.1:1080#s", "socks5", "", ""},
		{"base64 without colon", "socks5://dG9rZW4@192.0.2.1:1080#s", "socks5", "dG9rZW4", ""},
		{"no auth", "socks5://192.0.2.1:1080#s", "socks5", "", ""},
		{"empty password", "http://user:@192.0.2.1:8080#h", "http", "user", ""},
		{"https", "https://user:p%25ss@192.0.2.1:8443#h", "http", "user", "p%ss"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			proxies, err := ConvertsV2Ray([]byte(tc.uri))
			if !assert.NoError(t, err) || !assert.Len(t, proxies, 1) {
				return
			}
			assert.Equal(t, tc.typ, proxies[0]["type"])
			assert.Equal(t, tc.username, proxies[0]["username"])
			assert.Equal(t, tc.password, proxies[0]["password"])
			_, err = adapter.ParseProxy(proxies[0])
			assert.NoError(t, err)
		})
	}
}

func TestConvertsV2Ray_hysteria2PortHopping(t *testing.T) {
	uri := "hysteria2://letmein@example.com:443,5000-6000/?sni=example.com#hop"
	proxies, err := ConvertsV2Ray([]byte(uri))
	assert.Nil(t, err)
	assert.Equal(t, "example.com", proxies[0]["server"])
	assert.Equal(t, "443", proxies[0]["port"])
	assert.Equal(t, "443,5000-6000", proxies[0]["ports"])

	_, err = adapter.ParseProxy(proxies[0])
	assert.NoError(t, err)
}

func TestConvertsV2Ray_hysteria2PortHoppingIPv6(t *testing.T) {
	for _, tc := range []struct{ uri, server, port, ports string }{
		{"hysteria2://letmein@[2001:db8::1]:443,5000-6000/?sni=example.com#hop", "2001:db8::1", "443", "443,5000-6000"},
		{"hysteria2://letmein@[2001:db8::1]:5000-6000/?sni=example.com#range", "2001:db8::1", "5000", "5000-6000"},
		{"hysteria2://letmein@[fe80::1%25eth0]:443,5000-6000/?sni=example.com#zone", "fe80::1%eth0", "443", "443,5000-6000"},
	} {
		proxies, err := ConvertsV2Ray([]byte(tc.uri))
		if !assert.NoError(t, err) || !assert.Len(t, proxies, 1) {
			continue
		}
		assert.Equal(t, tc.server, proxies[0]["server"])
		assert.Equal(t, tc.port, proxies[0]["port"])
		assert.Equal(t, tc.ports, proxies[0]["ports"])

		_, err = adapter.ParseProxy(proxies[0])
		assert.NoError(t, err)
	}
}

func TestConvertsV2Ray_hysteria2RealmScheme(t *testing.T) {
	uri := "hysteria2+realm://tok3n@rendezvous.example.com:8443/rid42?auth=letmein&stun=stun1:3478&stun=stun2:3478&sni=example.com#realm"
	proxies, err := ConvertsV2Ray([]byte(uri))
	assert.Nil(t, err)
	p := proxies[0]
	assert.Equal(t, "hysteria2", p["type"])
	assert.Equal(t, "letmein", p["password"])
	assert.Equal(t, map[string]any{
		"enable":       true,
		"server-url":   "https://rendezvous.example.com:8443",
		"token":        "tok3n",
		"realm-id":     "rid42",
		"stun-servers": []string{"stun1:3478", "stun2:3478"},
	}, p["realm-opts"])

	_, err = adapter.ParseProxy(p)
	assert.NoError(t, err)
}

func TestConvertsV2RayTsubasa(t *testing.T) {
	uris := "tsubasa://test%3Apass%40word@[2001:db8::1]:15300?look=quic&sni=example.org,example.net&hello=browser&ports=443,8443&also=192.0.2.1,192.0.2.2:15301#test\n" +
		"tsubasa://pass@example.org:15300?obfs=tls#udp\n" +
		"tsubasa://pass@example.org:15300?ports=443,443\n" +
		"tsubasa://pass@example.org:15300?ports=0\n" +
		"tsubasa://pass@example.org:15300?ports=1,2,3,4,5,6,7,8,9\n" +
		"tsubasa://pass@example.org:15300?ports=443-445\n" +
		"tsubasa://pass@example.org:15300?transport=faketcp-auto&obfs=tls#auto"
	proxies, err := ConvertsV2Ray([]byte(uris))
	require.NoError(t, err)
	require.Len(t, proxies, 3)

	p := proxies[0]
	assert.Equal(t, "tsubasa", p["type"])
	assert.Equal(t, "2001:db8::1", p["server"])
	assert.Equal(t, "15300", p["port"])
	assert.Equal(t, "443,8443", p["ports"])
	assert.Equal(t, "test:pass@word", p["password"])
	assert.Equal(t, "quic", p["look"])
	assert.Equal(t, "example.org,example.net", p["look-name"])
	assert.Equal(t, "browser", p["hello"])
	assert.Equal(t, []string{"192.0.2.1", "192.0.2.2:15301"}, p["also"])

	for _, p := range proxies[1:] {
		assert.Equal(t, true, p["obfs"])
		assert.NotContains(t, p, "obfs-prefix")
	}
	for _, p := range proxies {
		_, err := adapter.ParseProxy(p)
		assert.NoError(t, err)
	}
	delete(p, "port")
	p["ports"] = "443,8443-8445,65535"
	_, err = adapter.ParseProxy(p)
	assert.NoError(t, err)
	for _, ports := range []string{"", "0", "443,,8443", "443,442-444", "1-9", "65536"} {
		p["ports"] = ports
		_, err = adapter.ParseProxy(p)
		assert.Error(t, err, ports)
	}
}

func TestConvertsV2RayMieru(t *testing.T) {
	mierusTest := "mierus://user:pass@1.2.3.4?handshake-mode=HANDSHAKE_NO_WAIT&mtu=1400&multiplexing=MULTIPLEXING_HIGH&port=6666&port=9998-9999&port=6489&port=4896&profile=default&protocol=TCP&protocol=TCP&protocol=UDP&protocol=UDP&traffic-pattern=CCoQARoECAEQCiIYCAMQASoIMDAwMTAyMDMqCDA0MDUwNjA3"

	expected := []map[string]any{
		{
			"name":            "default:6666/TCP",
			"type":            "mieru",
			"server":          "1.2.3.4",
			"port":            6666,
			"transport":       "TCP",
			"udp":             true,
			"username":        "user",
			"password":        "pass",
			"multiplexing":    "MULTIPLEXING_HIGH",
			"handshake-mode":  "HANDSHAKE_NO_WAIT",
			"traffic-pattern": "CCoQARoECAEQCiIYCAMQASoIMDAwMTAyMDMqCDA0MDUwNjA3",
		},
		{
			"name":            "default:9998-9999/TCP",
			"type":            "mieru",
			"server":          "1.2.3.4",
			"port-range":      "9998-9999",
			"transport":       "TCP",
			"udp":             true,
			"username":        "user",
			"password":        "pass",
			"multiplexing":    "MULTIPLEXING_HIGH",
			"handshake-mode":  "HANDSHAKE_NO_WAIT",
			"traffic-pattern": "CCoQARoECAEQCiIYCAMQASoIMDAwMTAyMDMqCDA0MDUwNjA3",
		},
		{
			"name":            "default:6489/UDP",
			"type":            "mieru",
			"server":          "1.2.3.4",
			"port":            6489,
			"transport":       "UDP",
			"udp":             true,
			"username":        "user",
			"password":        "pass",
			"multiplexing":    "MULTIPLEXING_HIGH",
			"handshake-mode":  "HANDSHAKE_NO_WAIT",
			"traffic-pattern": "CCoQARoECAEQCiIYCAMQASoIMDAwMTAyMDMqCDA0MDUwNjA3",
		},
		{
			"name":            "default:4896/UDP",
			"type":            "mieru",
			"server":          "1.2.3.4",
			"port":            4896,
			"transport":       "UDP",
			"udp":             true,
			"username":        "user",
			"password":        "pass",
			"multiplexing":    "MULTIPLEXING_HIGH",
			"handshake-mode":  "HANDSHAKE_NO_WAIT",
			"traffic-pattern": "CCoQARoECAEQCiIYCAMQASoIMDAwMTAyMDMqCDA0MDUwNjA3",
		},
	}

	proxies, err := ConvertsV2Ray([]byte(mierusTest))

	assert.Nil(t, err)
	assert.Equal(t, expected, proxies)

	_, err = adapter.ParseProxy(proxies[0])
	assert.NoError(t, err)
}

func TestConvertsV2RayMieruMinimal(t *testing.T) {
	mierusTest := "mierus://user:pass@example.com?port=443&protocol=TCP&profile=simple"

	expected := []map[string]any{
		{
			"name":      "simple:443/TCP",
			"type":      "mieru",
			"server":    "example.com",
			"port":      443,
			"transport": "TCP",
			"udp":       true,
			"username":  "user",
			"password":  "pass",
		},
	}

	proxies, err := ConvertsV2Ray([]byte(mierusTest))

	assert.Nil(t, err)
	assert.Equal(t, expected, proxies)

	_, err = adapter.ParseProxy(proxies[0])
	assert.NoError(t, err)
}

func TestConvertsV2RayMieruFragment(t *testing.T) {
	mierusTest := "mierus://user:pass@example.com?port=443&protocol=TCP&profile=default#myproxy"

	proxies, err := ConvertsV2Ray([]byte(mierusTest))

	assert.Nil(t, err)
	assert.Len(t, proxies, 1)
	assert.Equal(t, "myproxy:443/TCP", proxies[0]["name"])

	_, err = adapter.ParseProxy(proxies[0])
	assert.NoError(t, err)
}

func TestConvertsV2RayVlessRealityVisionTCPWithoutHeaderType(t *testing.T) {
	vlessTest := "vless://a1b2c3d4-eacc-4433-981b-7e5f9a8b@142.98.76.54:34888?encryption=none&security=reality&type=tcp&sni=github.io&fp=chrome&pbk=ppQ9FwLrLIa0AOrp1WvcyiaQ37vg2WSy_CD4bIdiTUw&sid=6ba85179f3a2b4c5&flow=xtls-rprx-vision#My-VLESS-Reality-Vision"

	proxies, err := ConvertsV2Ray([]byte(vlessTest))

	assert.Nil(t, err)
	assert.Len(t, proxies, 1)
	assert.Equal(t, "tcp", proxies[0]["network"])
	assert.Equal(t, "xtls-rprx-vision", proxies[0]["flow"])
	assert.Equal(t, "none", proxies[0]["encryption"])
	assert.Equal(t, "github.io", proxies[0]["servername"])
	assert.NotContains(t, proxies[0], "http-opts")
	assert.NotContains(t, proxies[0], "h2-opts")

	_, err = adapter.ParseProxy(proxies[0])
	assert.NoError(t, err)
}

func TestConvertsV2RayRealityMLKEM768(t *testing.T) {
	const publicKey = "ppQ9FwLrLIa0AOrp1WvcyiaQ37vg2WSy_CD4bIdiTUw"
	tests := []struct {
		name, query, publicKey string
		want                   any
	}{
		{"absent", "", publicKey, nil},
		{"empty", "&support-x25519mlkem768=", publicKey, nil},
		{"true", "&support-x25519mlkem768=true", publicKey, true},
		{"one", "&support-x25519mlkem768=1", publicKey, true},
		{"false", "&support-x25519mlkem768=false", publicKey, false},
		{"zero", "&support-x25519mlkem768=0", publicKey, false},
		{"invalid", "&support-x25519mlkem768=invalid", publicKey, nil},
		{"no-public-key", "&support-x25519mlkem768=true", "", nil},
	}
	for _, scheme := range []string{"vless", "vmess"} {
		for _, tt := range tests {
			t.Run(scheme+"/"+tt.name, func(t *testing.T) {
				uri := scheme + "://b831381d-6324-4d53-ad4f-8cda48b30811@example.com:443" +
					"?security=reality&type=tcp&sid=00112233&pbk=" + tt.publicKey + tt.query
				for _, input := range []string{uri, base64.StdEncoding.EncodeToString([]byte(uri))} {
					proxies, err := ConvertsV2Ray([]byte(input))
					if !assert.NoError(t, err) || !assert.Len(t, proxies, 1) {
						return
					}
					if tt.publicKey == "" {
						assert.NotContains(t, proxies[0], "reality-opts")
					} else {
						expected := map[string]any{
							"public-key": tt.publicKey,
							"short-id":   "00112233",
						}
						if tt.want != nil {
							expected["support-x25519mlkem768"] = tt.want
						}
						assert.Equal(t, expected, proxies[0]["reality-opts"])
					}
					_, err = adapter.ParseProxy(proxies[0])
					assert.NoError(t, err)
				}
			})
		}
	}
}

func TestConvertsV2RayVlessTCPHTTPHeaderType(t *testing.T) {
	vlessTest := "vless://uuid@example.com:443?security=tls&type=tcp&headerType=http&host=cdn.example.com&path=%2Fedge&method=POST#vless-http"

	proxies, err := ConvertsV2Ray([]byte(vlessTest))

	assert.Nil(t, err)
	assert.Len(t, proxies, 1)
	assert.Equal(t, "http", proxies[0]["network"])
	assert.Equal(t, map[string]any{
		"method": "POST",
		"path":   []string{"/edge"},
		"headers": map[string]any{
			"Host": []string{"cdn.example.com"},
		},
	}, proxies[0]["http-opts"])
	assert.NotContains(t, proxies[0], "h2-opts")

	_, err = adapter.ParseProxy(proxies[0])
	assert.NoError(t, err)
}

func TestConvertsV2RayVlessHTTPTransportUsesH2Opts(t *testing.T) {
	vlessTest := "vless://uuid@example.com:443?security=tls&type=http&host=cdn.example.com&path=%2Fgrpc#vless-h2"

	proxies, err := ConvertsV2Ray([]byte(vlessTest))

	assert.Nil(t, err)
	assert.Len(t, proxies, 1)
	assert.Equal(t, "h2", proxies[0]["network"])
	assert.Equal(t, map[string]any{
		"host": []string{"cdn.example.com"},
		"path": "/grpc",
	}, proxies[0]["h2-opts"])
	assert.NotContains(t, proxies[0], "http-opts")

	_, err = adapter.ParseProxy(proxies[0])
	assert.NoError(t, err)
}

// Regression test for MetaCubeX/mihomo#2738: the legacy v2rayN-style
// base64-JSON VMess parser must place `host` under h2-opts.host instead
// of stranding it inside a non-existent h2-opts.headers.Host key.
func TestConvertsV2RayVmessBase64H2Transport(t *testing.T) {
	// base64 payload decodes to:
	// {"v":"2","ps":"demo","add":"server.example.com","port":"443",
	//  "id":"b831381d-6324-4d53-ad4f-8cda48b30811","aid":"0","scy":"auto",
	//  "net":"h2","type":"none","host":"cdn.example.com","path":"/grpc","tls":"tls"}
	vmessTest := "vmess://eyJ2IjoiMiIsInBzIjoiZGVtbyIsImFkZCI6InNlcnZlci5leGFtcGxlLmNvbSIsInBvcnQiOiI0NDMiLCJpZCI6ImI4MzEzODFkLTYzMjQtNGQ1My1hZDRmLThjZGE0OGIzMDgxMSIsImFpZCI6IjAiLCJzY3kiOiJhdXRvIiwibmV0IjoiaDIiLCJ0eXBlIjoibm9uZSIsImhvc3QiOiJjZG4uZXhhbXBsZS5jb20iLCJwYXRoIjoiL2dycGMiLCJ0bHMiOiJ0bHMifQ=="

	proxies, err := ConvertsV2Ray([]byte(vmessTest))

	assert.Nil(t, err)
	assert.Len(t, proxies, 1)
	assert.Equal(t, "h2", proxies[0]["network"])
	assert.Equal(t, map[string]any{
		"host": []string{"cdn.example.com"},
		"path": "/grpc",
	}, proxies[0]["h2-opts"])
	assert.NotContains(t, proxies[0], "http-opts")

	_, err = adapter.ParseProxy(proxies[0])
	assert.NoError(t, err)
}

// `net: http` with `type != "http"` is remapped to h2 transport
// at converter.go's network-resolution step, so it must produce the
// same h2-opts shape as `net: h2`. Guards against regression if the
// remap rule is changed later.
func TestConvertsV2RayVmessBase64HTTPRemappedToH2Transport(t *testing.T) {
	// base64 payload decodes to:
	// {"v":"2","ps":"demo-http-remapped","add":"server.example.com","port":"443",
	//  "id":"b831381d-6324-4d53-ad4f-8cda48b30811","aid":"0","scy":"auto",
	//  "net":"http","type":"none","host":"cdn.example.com","path":"/grpc","tls":"tls"}
	vmessTest := "vmess://eyJ2IjoiMiIsInBzIjoiZGVtby1odHRwLXJlbWFwcGVkIiwiYWRkIjoic2VydmVyLmV4YW1wbGUuY29tIiwicG9ydCI6IjQ0MyIsImlkIjoiYjgzMTM4MWQtNjMyNC00ZDUzLWFkNGYtOGNkYTQ4YjMwODExIiwiYWlkIjoiMCIsInNjeSI6ImF1dG8iLCJuZXQiOiJodHRwIiwidHlwZSI6Im5vbmUiLCJob3N0IjoiY2RuLmV4YW1wbGUuY29tIiwicGF0aCI6Ii9ncnBjIiwidGxzIjoidGxzIn0="

	proxies, err := ConvertsV2Ray([]byte(vmessTest))

	assert.Nil(t, err)
	assert.Len(t, proxies, 1)
	assert.Equal(t, "h2", proxies[0]["network"])
	assert.Equal(t, map[string]any{
		"host": []string{"cdn.example.com"},
		"path": "/grpc",
	}, proxies[0]["h2-opts"])
	assert.NotContains(t, proxies[0], "http-opts")

	_, err = adapter.ParseProxy(proxies[0])
	assert.NoError(t, err)
}

// httpupgrade is a ws-opts mode of the ws transport, not a network of its
// own, so links with type=httpupgrade must become network ws with
// v2ray-http-upgrade set.
func TestConvertsV2RayVlessHTTPUpgrade(t *testing.T) {
	for _, tt := range []struct {
		name     string
		link     string
		fastOpen bool
	}{
		{"without ed", "vless://uuid@example.com:443?security=tls&type=httpupgrade&host=cdn.example.com&path=%2Fup#vless-hu", false},
		{"with ed", "vless://uuid@example.com:443?security=tls&type=httpupgrade&host=cdn.example.com&path=%2Fup&ed=2048#vless-hu", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			proxies, err := ConvertsV2Ray([]byte(tt.link))
			assert.Nil(t, err)
			assert.Len(t, proxies, 1)
			assert.Equal(t, "ws", proxies[0]["network"])

			wsOpts, ok := proxies[0]["ws-opts"].(map[string]any)
			assert.True(t, ok)
			assert.Equal(t, true, wsOpts["v2ray-http-upgrade"])
			assert.Equal(t, "/up", wsOpts["path"])
			assert.Equal(t, "cdn.example.com", wsOpts["headers"].(map[string]any)["Host"])
			if tt.fastOpen {
				assert.Equal(t, true, wsOpts["v2ray-http-upgrade-fast-open"])
			} else {
				assert.NotContains(t, wsOpts, "v2ray-http-upgrade-fast-open")
			}
			assert.NotContains(t, wsOpts, "max-early-data")

			_, err = adapter.ParseProxy(proxies[0])
			assert.NoError(t, err)
		})
	}
}

func TestConvertsV2RayVlessWSNotHTTPUpgrade(t *testing.T) {
	proxies, err := ConvertsV2Ray([]byte("vless://uuid@example.com:443?security=tls&type=ws&host=cdn.example.com&path=%2Fws&ed=2048#vless-ws"))
	assert.Nil(t, err)
	assert.Len(t, proxies, 1)
	assert.Equal(t, "ws", proxies[0]["network"])
	wsOpts := proxies[0]["ws-opts"].(map[string]any)
	assert.NotContains(t, wsOpts, "v2ray-http-upgrade")
	assert.Equal(t, 2048, wsOpts["max-early-data"])
}

func TestConvertsV2RayVmessBase64HTTPUpgrade(t *testing.T) {
	for _, tt := range []struct {
		name     string
		path     string
		fastOpen bool
	}{
		{"without ed", "/up", false},
		{"with ed", "/up?ed=2048", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			payload := `{"v":"2","ps":"vmess-hu","add":"server.example.com","port":"443",` +
				`"id":"b831381d-6324-4d53-ad4f-8cda48b30811","aid":"0","scy":"auto",` +
				`"net":"httpupgrade","type":"none","host":"cdn.example.com","path":"` + tt.path + `","tls":"tls"}`
			vmessTest := "vmess://" + base64.StdEncoding.EncodeToString([]byte(payload))

			proxies, err := ConvertsV2Ray([]byte(vmessTest))
			assert.Nil(t, err)
			assert.Len(t, proxies, 1)
			assert.Equal(t, "ws", proxies[0]["network"])

			wsOpts, ok := proxies[0]["ws-opts"].(map[string]any)
			assert.True(t, ok)
			assert.Equal(t, true, wsOpts["v2ray-http-upgrade"])
			assert.Equal(t, "/up", wsOpts["path"])
			assert.Equal(t, map[string]any{"Host": "cdn.example.com"}, wsOpts["headers"])
			if tt.fastOpen {
				assert.Equal(t, true, wsOpts["v2ray-http-upgrade-fast-open"])
			} else {
				assert.NotContains(t, wsOpts, "v2ray-http-upgrade-fast-open")
			}
			assert.NotContains(t, wsOpts, "max-early-data")

			_, err = adapter.ParseProxy(proxies[0])
			assert.NoError(t, err)
		})
	}
}

func TestConvertsV2RayTrojanHTTPUpgrade(t *testing.T) {
	proxies, err := ConvertsV2Ray([]byte("trojan://secret@example.com:443?security=tls&type=httpupgrade&host=cdn.example.com&path=%2Fup#trojan-hu"))
	assert.Nil(t, err)
	assert.Len(t, proxies, 1)
	assert.Equal(t, "ws", proxies[0]["network"])

	wsOpts, ok := proxies[0]["ws-opts"].(map[string]any)
	assert.True(t, ok)
	assert.Equal(t, true, wsOpts["v2ray-http-upgrade"])
	assert.Equal(t, "/up", wsOpts["path"])
	headers, ok := wsOpts["headers"].(map[string]any)
	assert.True(t, ok)
	assert.Equal(t, "cdn.example.com", headers["Host"])

	_, err = adapter.ParseProxy(proxies[0])
	assert.NoError(t, err)
}

func TestConvertsV2RayTrojanWSHost(t *testing.T) {
	for _, tt := range []struct {
		name string
		link string
		host any
	}{
		{"with host", "trojan://secret@192.0.2.1:443?security=tls&type=ws&host=cdn.example.com&path=%2Fws#trojan-ws", "cdn.example.com"},
		{"host and sni", "trojan://secret@192.0.2.1:443?security=tls&sni=front.example.com&type=ws&host=cdn.example.com&path=%2Fws#trojan-ws", "cdn.example.com"},
		{"without host", "trojan://secret@192.0.2.1:443?security=tls&type=ws&path=%2Fws#trojan-ws", nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			proxies, err := ConvertsV2Ray([]byte(tt.link))
			require.NoError(t, err)
			require.Len(t, proxies, 1)
			assert.Equal(t, "ws", proxies[0]["network"])

			wsOpts, ok := proxies[0]["ws-opts"].(map[string]any)
			require.True(t, ok)
			assert.Equal(t, "/ws", wsOpts["path"])
			headers, ok := wsOpts["headers"].(map[string]any)
			require.True(t, ok)
			assert.Equal(t, tt.host, headers["Host"])

			_, err = adapter.ParseProxy(proxies[0])
			assert.NoError(t, err)
		})
	}
}

func TestConvertsV2RaySSLegacyBase64(t *testing.T) {
	plain := "aes-256-gcm:~~~~@192.0.2.1:8888"
	for name, enc := range map[string]*base64.Encoding{
		"padded":       base64.StdEncoding,
		"unpadded":     base64.RawStdEncoding,
		"url-padded":   base64.URLEncoding,
		"url-unpadded": base64.RawURLEncoding,
	} {
		t.Run(name, func(t *testing.T) {
			proxies, err := ConvertsV2Ray([]byte("ss://" + enc.EncodeToString([]byte(plain)) + "#ss-legacy"))
			require.NoError(t, err)
			require.Len(t, proxies, 1)
			assert.Equal(t, "192.0.2.1", proxies[0]["server"])
			assert.Equal(t, "8888", proxies[0]["port"])
			assert.Equal(t, "aes-256-gcm", proxies[0]["cipher"])
			assert.Equal(t, "~~~~", proxies[0]["password"])

			_, err = adapter.ParseProxy(proxies[0])
			assert.NoError(t, err)
		})
	}
}
