package outbound

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/ca"
	"github.com/metacubex/mihomo/component/ech"
	C "github.com/metacubex/mihomo/constant"

	"github.com/metacubex/quic-go"
	"github.com/metacubex/tls"
)

type recordingPacketDialer struct {
	listenCalls atomic.Int32
}

func (d *recordingPacketDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, errors.New("unexpected DialContext")
}

func (d *recordingPacketDialer) ListenPacket(context.Context, string, string, netip.AddrPort) (net.PacketConn, error) {
	d.listenCalls.Add(1)
	return nil, errors.New("unexpected ListenPacket")
}

func generateSelfSignedCert(t *testing.T, dnsName string) (tls.Certificate, string) {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ECDSA key: %v", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}

	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("load X509KeyPair: %v", err)
	}

	return cert, ca.CalculateFingerprint(der)
}

type echQUICServer struct {
	listener     *quic.Listener
	port         int
	echConfigB64 string
	fingerprint  string

	mu        sync.Mutex
	outerSNIs []string
	innerSNIs []string
}

func startECHQUICServer(t *testing.T, publicName, innerSNI string) *echQUICServer {
	t.Helper()

	echConfigB64, echKeyPEM, err := ech.GenECHConfig(publicName)
	if err != nil {
		t.Fatalf("GenECHConfig: %v", err)
	}

	cert, fingerprint := generateSelfSignedCert(t, innerSNI)

	srv := &echQUICServer{
		echConfigB64: echConfigB64,
		fingerprint:  fingerprint,
	}

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"h3"},
	}
	if err := ech.LoadECHKey(echKeyPEM, tlsCfg); err != nil {
		t.Fatalf("LoadECHKey: %v", err)
	}
	origGetECHKeys := tlsCfg.GetEncryptedClientHelloKeys
	tlsCfg.GetEncryptedClientHelloKeys = func(info *tls.ClientHelloInfo) ([]tls.EncryptedClientHelloKey, error) {
		srv.mu.Lock()
		srv.outerSNIs = append(srv.outerSNIs, info.ServerName)
		srv.mu.Unlock()
		return origGetECHKeys(info)
	}
	tlsCfg.GetCertificate = func(info *tls.ClientHelloInfo) (*tls.Certificate, error) {
		srv.mu.Lock()
		srv.innerSNIs = append(srv.innerSNIs, info.ServerName)
		srv.mu.Unlock()
		return &cert, nil
	}

	listener, err := quic.ListenAddr("127.0.0.1:0", tlsCfg, &quic.Config{
		EnableDatagrams: true,
		Allow0RTT:       true,
	})
	if err != nil {
		t.Fatalf("quic.ListenAddr: %v", err)
	}
	srv.listener = listener
	srv.port = listener.Addr().(*net.UDPAddr).Port

	go func() {
		for {
			conn, err := listener.Accept(context.Background())
			if err != nil {
				return
			}
			go func(c *quic.Conn) {
				<-c.Context().Done()
			}(conn)
		}
	}()

	t.Cleanup(func() {
		_ = listener.Close()
	})

	return srv
}

func (s *echQUICServer) snapshotSNIs() (outerSNIs, innerSNIs []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	outerSNIs = append([]string(nil), s.outerSNIs...)
	innerSNIs = append([]string(nil), s.innerSNIs...)
	return outerSNIs, innerSNIs
}

func TestTuicDialAppliesECH(t *testing.T) {
	const (
		publicName = "public.example"
		innerSNI   = "secret.example"
	)

	for _, reduceRTT := range []bool{false, true} {
		name := "standard"
		if reduceRTT {
			name = "reduce-rtt"
		}
		t.Run(name, func(t *testing.T) {
			srv := startECHQUICServer(t, publicName, innerSNI)

			proxy, err := NewTuic(TuicOption{
				Name:        "tuic-ech-test",
				Server:      "127.0.0.1",
				Port:        srv.port,
				UUID:        "00000000-0000-0000-0000-000000000000",
				Password:    "test-password",
				SNI:         innerSNI,
				Fingerprint: srv.fingerprint,
				ReduceRtt:   reduceRTT,
				ECHOpts: ECHOptions{
					Enable: true,
					Config: srv.echConfigB64,
				},
			})
			if err != nil {
				t.Fatalf("NewTuic: %v", err)
			}

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			quicConn, err := proxy.dial(ctx)
			if err != nil {
				t.Fatalf("proxy.dial: %v", err)
			}
			defer func() {
				_ = quicConn.CloseWithError(0, "")
			}()

			state := quicConn.ConnectionState().TLS
			if !state.ECHAccepted {
				t.Fatalf("TLS.ECHAccepted = false, want true")
			}
			if state.ServerName != innerSNI {
				t.Fatalf("TLS.ServerName = %q, want %q", state.ServerName, innerSNI)
			}
			if state.NegotiatedProtocol != "h3" {
				t.Fatalf("TLS.NegotiatedProtocol = %q, want %q", state.NegotiatedProtocol, "h3")
			}
			if proxy.tlsConfig.EncryptedClientHelloConfigList != nil {
				t.Fatalf("proxy.tlsConfig.EncryptedClientHelloConfigList was mutated in place")
			}

			outerSNIs, innerSNIs := srv.snapshotSNIs()
			if len(outerSNIs) == 0 || outerSNIs[0] != publicName {
				t.Fatalf("server outer SNIs = %v, want [%q]", outerSNIs, publicName)
			}
			if len(innerSNIs) == 0 || innerSNIs[0] != innerSNI {
				t.Fatalf("server inner SNIs = %v, want [%q]", innerSNIs, innerSNI)
			}
		})
	}
}

func TestTuicDialECHConcurrent(t *testing.T) {
	const (
		publicName = "public.example"
		innerSNI   = "secret.example"
		workers    = 6
	)

	srv := startECHQUICServer(t, publicName, innerSNI)

	proxy, err := NewTuic(TuicOption{
		Name:        "tuic-ech-concurrent",
		Server:      "127.0.0.1",
		Port:        srv.port,
		UUID:        "00000000-0000-0000-0000-000000000000",
		Password:    "test-password",
		SNI:         innerSNI,
		Fingerprint: srv.fingerprint,
		ECHOpts: ECHOptions{
			Enable: true,
			Config: srv.echConfigB64,
		},
	})
	if err != nil {
		t.Fatalf("NewTuic: %v", err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, workers)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			quicConn, err := proxy.dial(ctx)
			if err != nil {
				errs <- err
				return
			}
			defer func() {
				_ = quicConn.CloseWithError(0, "")
			}()

			if !quicConn.ConnectionState().TLS.ECHAccepted {
				errs <- errors.New("TLS.ECHAccepted = false, want true")
			}
		}()
	}

	wg.Wait()
	close(errs)

	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if proxy.tlsConfig.EncryptedClientHelloConfigList != nil {
		t.Fatalf("proxy.tlsConfig.EncryptedClientHelloConfigList was mutated in place")
	}
}

func TestTuicDialECHResolveErrorAbortsDial(t *testing.T) {
	dialer := &recordingPacketDialer{}
	proxy, err := NewTuic(TuicOption{
		BasicOption: BasicOption{
			DialerForAPI: C.Dialer(dialer),
		},
		Name:           "tuic-ech-error",
		Server:         "127.0.0.1",
		Port:           443,
		UUID:           "00000000-0000-0000-0000-000000000000",
		Password:       "test-password",
		SNI:            "secret.example",
		SkipCertVerify: true,
		ECHOpts: ECHOptions{
			Enable: true,
		},
	})
	if err != nil {
		t.Fatalf("NewTuic: %v", err)
	}

	sentinel := errors.New("ech lookup failed")
	proxy.echConfig = &ech.Config{
		GetEncryptedClientHelloConfigList: func(ctx context.Context, serverName string) ([]byte, error) {
			if serverName != "secret.example" {
				t.Errorf("GetEncryptedClientHelloConfigList serverName = %q, want %q", serverName, "secret.example")
			}
			return nil, sentinel
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	_, err = proxy.dial(ctx)
	if !errors.Is(err, sentinel) {
		t.Fatalf("proxy.dial error = %v, want wrapped %v", err, sentinel)
	}
	if got := dialer.listenCalls.Load(); got != 0 {
		t.Fatalf("ListenPacket called %d times on ECH resolution failure, want 0", got)
	}
}

func TestTuicDialWithoutECH(t *testing.T) {
	const (
		publicName = "public.example"
		innerSNI   = "secret.example"
	)

	srv := startECHQUICServer(t, publicName, innerSNI)

	proxy, err := NewTuic(TuicOption{
		Name:        "tuic-plain-test",
		Server:      "127.0.0.1",
		Port:        srv.port,
		UUID:        "00000000-0000-0000-0000-000000000000",
		Password:    "test-password",
		SNI:         innerSNI,
		Fingerprint: srv.fingerprint,
	})
	if err != nil {
		t.Fatalf("NewTuic: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	quicConn, err := proxy.dial(ctx)
	if err != nil {
		t.Fatalf("proxy.dial: %v", err)
	}
	defer func() {
		_ = quicConn.CloseWithError(0, "")
	}()

	state := quicConn.ConnectionState().TLS
	if state.ECHAccepted {
		t.Fatalf("TLS.ECHAccepted = true without ech-opts, want false")
	}
	if state.ServerName != innerSNI {
		t.Fatalf("TLS.ServerName = %q, want %q", state.ServerName, innerSNI)
	}
}
