package outbound

import (
	"bytes"
	"context"
	"testing"

	"github.com/metacubex/mihomo/component/ech"

	"github.com/metacubex/tls"
)

// The ECH config a Hysteria handshake was made with is the one looked at for its error, even
// when another connection has changed the node's shared TLS settings since.
func TestHysteriaHandshakeConfig(t *testing.T) {
	usedList := []byte("used")
	h := &Hysteria{
		Base:      &Base{},
		tlsConfig: &tls.Config{ServerName: "example.com"},
		echConfig: &ech.Config{GetEncryptedClientHelloConfigList: func(ctx context.Context, serverName string) ([]byte, error) {
			return usedList, nil
		}},
	}
	hdc, handshakeConfig := h.genHdc(context.Background())
	if handshakeConfig() != nil {
		t.Fatal("handshake settings before any handshake")
	}
	if _, err := hdc.RemoteAddr("127.0.0.1:443"); err != nil {
		t.Fatal(err)
	}
	// another connection
	h.tlsConfig.EncryptedClientHelloConfigList = []byte("other")
	config := handshakeConfig()
	if config == nil || config.ServerName != "example.com" || !bytes.Equal(config.EncryptedClientHelloConfigList, usedList) {
		t.Fatalf("wrong handshake settings %+v", config)
	}
}
