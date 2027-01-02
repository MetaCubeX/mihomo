package tls

import (
	"bytes"
	"encoding/hex"
	"testing"

	utls "github.com/metacubex/utls"
)

func TestSafariECH(t *testing.T) {
	id, ok := GetFingerprint("safari")
	if !ok || id != utls.HelloSafari_Auto {
		t.Fatal("expected the Safari preset")
	}
	// ECHConfigList for public.example with an X25519 public key (RFC 7748).
	list, err := hex.DecodeString("0041fe0d003d01002000208520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a000400010001200e7075626c69632e6578616d706c650000")
	if err != nil {
		t.Fatal(err)
	}
	c := UClient(nil, &utls.Config{
		ServerName:                     "secret.example",
		MinVersion:                     VersionTLS13,
		EncryptedClientHelloConfigList: list,
	}, id)
	if err := c.BuildHandshakeState(); err != nil {
		t.Fatal(err)
	}
	raw := c.HandshakeState.Hello.Raw
	if !bytes.Contains(raw, []byte("public.example")) || bytes.Contains(raw, []byte("secret.example")) {
		t.Fatal("unexpected outer ClientHello server name")
	}
}
