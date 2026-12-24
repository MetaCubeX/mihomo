package nakis

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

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

func normalizePin(p string) (string, error) {
	p = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(p), ":", ""))
	if raw, err := hex.DecodeString(p); err != nil || len(raw) != sha256.Size {
		return "", fmt.Errorf("pin %q is not a sha256 hex digest", p)
	}
	return p, nil
}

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

func bindOf(state tls.ConnectionState) ([]byte, error) {
	return state.ExportKeyingMaterial("nakis/bind", nil, 32)
}
