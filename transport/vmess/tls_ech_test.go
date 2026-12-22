package vmess

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/ca"
	"github.com/metacubex/mihomo/component/ech"

	"github.com/metacubex/tls"
)

// StreamTLSConn (VLESS, VMess, Trojan, AnyTLS, gRPC, ... over TLS) picks up retry_configs
// when the server has rotated its ECH key, with and without client-fingerprint (utls).
func TestStreamTLSConnECHRetryConfigs(t *testing.T) {
	const publicName, innerName = "public.example.com", "inner.example.com"

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "mihomo ECH test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	if err = ca.AddCertificate(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ca.ResetCertificate)
	issue := func(name string) *tls.Certificate {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()),
			DNSNames:     []string{name},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}, caCert, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	}
	publicCert, innerCert := issue(publicName), issue(innerName)

	_, currentKeyPem, err := ech.GenECHConfig(publicName)
	if err != nil {
		t.Fatal(err)
	}
	serverConfig := &tls.Config{
		NextProtos: []string{"h2", "http/1.1"}, // as Cloudflare
		GetCertificate: func(info *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if info.ServerName == innerName {
				return innerCert, nil
			}
			return publicCert, nil
		},
	}
	if err = ech.LoadECHKey(currentKeyPem, serverConfig); err != nil {
		t.Fatal(err)
	}
	getKeys := serverConfig.GetEncryptedClientHelloKeys
	serverConfig.GetEncryptedClientHelloKeys = func(info *tls.ClientHelloInfo) ([]tls.EncryptedClientHelloKey, error) {
		keys, err := getKeys(info)
		for i := range keys {
			keys[i].SendAsRetry = true
		}
		return keys, err
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var innerNames atomic.Int32
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				tlsConn := tls.Server(conn, serverConfig)
				if tlsConn.Handshake() != nil {
					return
				}
				if tlsConn.ConnectionState().ServerName == innerName {
					innerNames.Add(1)
				}
				_, _ = tlsConn.Write([]byte(tlsConn.ConnectionState().ServerName))
				_ = tlsConn.Close()
			}()
		}
	}()

	for _, clientFingerprint := range []string{"", "chrome"} {
		t.Run("client-fingerprint="+clientFingerprint, func(t *testing.T) {
			innerNames.Store(0)
			staleBase64, _, err := ech.GenECHConfig(publicName)
			if err != nil {
				t.Fatal(err)
			}
			staleList, _ := base64.StdEncoding.DecodeString(staleBase64)
			echConfig := &ech.Config{GetEncryptedClientHelloConfigList: func(ctx context.Context, serverName string) ([]byte, error) {
				return staleList, nil
			}}
			dial := func() (net.Conn, error) {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				conn, err := net.Dial("tcp", listener.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				tlsConn, err := StreamTLSConn(ctx, conn, &TLSConfig{
					Host:              innerName,
					ClientFingerprint: clientFingerprint,
					ECH:               echConfig,
				})
				if err != nil {
					_ = conn.Close()
					return nil, err
				}
				return tlsConn, nil
			}

			// what adapter.Proxy does: the first connection succeeds after one retry
			dials := 0
			conn, err := ech.RetryOnRejection(context.Background(), func() (net.Conn, error) {
				dials++
				return dial()
			})
			if err != nil {
				t.Fatal(err)
			}
			serverName, _ := io.ReadAll(conn)
			_ = conn.Close()
			if string(serverName) != innerName || dials != 2 {
				t.Fatalf("server saw %q after %d dials", serverName, dials)
			}

			// later connections use the cached config directly
			conn, err = dial()
			if err != nil {
				t.Fatal(err)
			}
			serverName, _ = io.ReadAll(conn)
			_ = conn.Close()
			if string(serverName) != innerName || innerNames.Load() != 2 {
				t.Fatalf("server saw the inner name %d times, want 2", innerNames.Load())
			}
		})
	}
}
