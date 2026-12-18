package nakis

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/metacubex/mihomo/component/ca"
	"github.com/metacubex/mihomo/component/ech"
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
	if o.ServerName == "" && len(o.Pins) == 0 {
		return nil, errors.New("tls needs sni or tls_pins")
	}
	if len(o.ECHConfig) > 0 && o.ServerName == "" {
		return nil, errors.New("ech needs sni")
	}
	cfg := &tls.Config{
		ServerName:                     o.ServerName,
		MinVersion:                     tls.VersionTLS13,
		NextProtos:                     []string{"http/1.1"},
		EncryptedClientHelloConfigList: o.ECHConfig,
	}
	if len(o.Pins) == 0 {
		return cfg, nil
	}
	pins := make(map[string]struct{}, len(o.Pins))
	for _, p := range o.Pins {
		n, err := normalizePin(p)
		if err != nil {
			return nil, err
		}
		pins[n] = struct{}{}
	}
	cfg.InsecureSkipVerify = true
	cfg.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
		if len(raw) == 0 {
			return errors.New("server sent no certificate")
		}
		leaf, err := x509.ParseCertificate(raw[0])
		if err != nil {
			return err
		}
		sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
		if _, ok := pins[hex.EncodeToString(sum[:])]; !ok {
			return errors.New("server certificate does not match any tls-pins entry")
		}
		return nil
	}
	return cfg, nil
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
