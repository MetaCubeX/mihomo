package config_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/ca"
	"github.com/metacubex/mihomo/config"
	// defines a symbol config links to
	_ "github.com/metacubex/mihomo/hub/executor"
)

// outbounds capture the cert pool while parsing, so custom CAs must be in it by then
func TestParseRawConfigLoadsCustomCertificates(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	ca.ResetCertificate()
	t.Cleanup(ca.ResetCertificate)

	rawCfg := config.DefaultRawConfig()
	rawCfg.TLS.CustomTrustCert = []string{string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}
	if _, err = config.ParseRawConfig(rawCfg); err != nil {
		t.Fatal(err)
	}

	if _, err = cert.Verify(x509.VerifyOptions{Roots: ca.GetCertPool()}); err != nil {
		t.Fatalf("custom certificate not trusted after parsing: %v", err)
	}
}
