package tls

import (
	"net"
	"testing"

	utls "github.com/metacubex/utls"
	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/exp/slices"
)

func TestRealityALPN(t *testing.T) {
	for _, tc := range []struct {
		name        string
		input, want []string
	}{
		{"default", nil, []string{"h2", "http/1.1"}},
		{"empty", []string{}, nil},
		{"explicit", []string{"http/1.1"}, []string{"http/1.1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			left, right := net.Pipe()
			defer left.Close()
			defer right.Close()
			cfg := &utls.Config{ServerName: "example.org"}
			c := utls.UClient(left, cfg, utls.HelloChrome_Auto)
			if err := buildRealityHello(c, cfg, tc.input); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 2; i++ {
				if i == 1 {
					if err := BuildRemovedX25519MLKEM768HandshakeState(c); err != nil {
						t.Fatal(err)
					}
				}
				got := readHelloALPN(t, c.HandshakeState.Hello.Raw)
				if !slices.Equal(got, tc.want) || !slices.Equal(cfg.NextProtos, tc.want) {
					t.Fatalf("wire %v config %v want %v", got, cfg.NextProtos, tc.want)
				}
			}
		})
	}
}

// Check the serialized extension, not just the fingerprint template.
func readHelloALPN(t *testing.T, raw []byte) []string {
	t.Helper()
	s := cryptobyte.String(raw)
	var exts, body, list, proto cryptobyte.String
	if !s.Skip(4+2+32) || !s.ReadUint8LengthPrefixed(&body) || !s.ReadUint16LengthPrefixed(&body) || !s.ReadUint8LengthPrefixed(&body) || !s.ReadUint16LengthPrefixed(&exts) {
		t.Fatal("invalid ClientHello")
	}
	for !exts.Empty() {
		var id uint16
		if !exts.ReadUint16(&id) || !exts.ReadUint16LengthPrefixed(&body) {
			t.Fatal("invalid extension")
		}
		if id != 16 {
			continue
		}
		if !body.ReadUint16LengthPrefixed(&list) || list.Empty() {
			t.Fatal("invalid ALPN")
		}
		var result []string
		for !list.Empty() {
			if !list.ReadUint8LengthPrefixed(&proto) {
				t.Fatal("invalid protocol")
			}
			result = append(result, string(proto))
		}
		return result
	}
	return nil
}
