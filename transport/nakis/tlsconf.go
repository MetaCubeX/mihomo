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
	ServerName  string
	SkipVerify  bool
	Pins        []string
	ALPN        []string
	Certificate string
	PrivateKey  string
}

func PinOf(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

func normalizePin(p string) (string, error) {
	p = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(p), ":", ""))
	if raw, err := hex.DecodeString(p); err != nil || len(raw) != sha256.Size {
		return "", fmt.Errorf("pin %q is not a sha256 hex digest", p)
	}
	return p, nil
}

func BuildClientTLS(o TLSClientOptions) (*tls.Config, error) {
	alpn := o.ALPN
	if len(alpn) == 0 {
		alpn = []string{"h2", "http/1.1"}
	}
	cfg := &tls.Config{
		ServerName:                  o.ServerName,
		MinVersion:                  tls.VersionTLS12,
		NextProtos:                  alpn,
		DynamicRecordSizingDisabled: true,
		ClientSessionCache:          tls.NewLRUClientSessionCache(64),
		InsecureSkipVerify:          o.SkipVerify,
	}
	cfg, err := ca.GetTLSConfig(ca.Option{
		TLSConfig:   cfg,
		Certificate: o.Certificate,
		PrivateKey:  o.PrivateKey,
	})
	if err != nil {
		return nil, err
	}

	if len(o.Pins) == 0 {
		if o.ServerName == "" && !o.SkipVerify {
			return nil, errors.New("tls needs sni or tls-pins")
		}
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
		if _, ok := pins[PinOf(leaf)]; !ok {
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
		MinVersion:                  tls.VersionTLS13,
		NextProtos:                  []string{"http/1.1"},
		DynamicRecordSizingDisabled: true,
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
