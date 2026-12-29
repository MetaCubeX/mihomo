package nakis

import (
	"encoding/base64"
	"errors"

	"github.com/metacubex/mihomo/component/ca"
	"github.com/metacubex/mihomo/component/ech"
	"github.com/metacubex/mihomo/transport/nakis/internal/secure"
	"github.com/metacubex/tls"
)

type TLSClientOptions struct {
	ServerName string
	Pins       []string
	ECHConfig  []byte
}

// BuildClientTLS validates SNI, pin and ECH options with the same rules used
// by the runtime client. The runtime builds its own config internally; this
// helper is kept for callers that need the raw TLS config.
func BuildClientTLS(o TLSClientOptions) (*tls.Config, error) {
	kit := secure.ClientKit{
		ServerName: o.ServerName,
		Pins:       append([]string(nil), o.Pins...),
	}
	if len(o.ECHConfig) > 0 {
		kit.ECHConfig = base64.StdEncoding.EncodeToString(o.ECHConfig)
	}
	return secure.ClientTLS(kit)
}

type TLSServerOptions struct {
	Certificate string
	PrivateKey  string
	ECHKey      string
}

// BuildServerTLS loads a mihomo certificate/key pair (inline PEM or safe path)
// and optional mihomo-format ECH key, with TLS 1.3 and http/1.1 ALPN fixed to
// match the Nakis handshake.
func BuildServerTLS(o TLSServerOptions) (*tls.Config, error) {
	if o.Certificate == "" || o.PrivateKey == "" {
		return nil, errors.New("nakis tls needs certificate and private-key")
	}
	loader, err := ca.NewTLSKeyPairLoader(o.Certificate, o.PrivateKey)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return loader()
		},
	}
	if o.ECHKey != "" {
		if err := ech.LoadECHKey(o.ECHKey, cfg); err != nil {
			return nil, err
		}
	}
	return cfg, nil
}
