package ech

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	tlsC "github.com/metacubex/mihomo/component/tls"
	"github.com/metacubex/mihomo/log"

	"github.com/metacubex/quic-go"
	"github.com/metacubex/tls"
	utls "github.com/metacubex/utls"
	"golang.org/x/crypto/cryptobyte"
)

const (
	testPublicName = "public.example.com"
	testInnerName  = "inner.example.com"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "mihomo ECH test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &testCA{cert: cert, key: key, pool: pool}
}

func (ca *testCA) issue(t *testing.T, name string) utls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: name},
		DNSNames:     []string{name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return utls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// newTestECHKey returns an ECH key with the given config_id and the ECHConfigList a client
// would be given for it.
func newTestECHKey(t *testing.T, configID uint8, sendAsRetry bool) (utls.EncryptedClientHelloKey, []byte) {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	config := marshalECHConfig(configID, key.PublicKey().Bytes(), testPublicName, 0)
	builder := cryptobyte.NewBuilder(nil)
	builder.AddUint16LengthPrefixed(func(builder *cryptobyte.Builder) {
		builder.AddBytes(config)
	})
	return utls.EncryptedClientHelloKey{Config: config, PrivateKey: key.Bytes(), SendAsRetry: sendAsRetry}, builder.BytesOrPanic()
}

type testServer struct {
	addr       string
	handshakes atomic.Int32
	// innerNames counts the successful handshakes in which the server saw the inner name
	innerNames atomic.Int32
}

type testServerOptions struct {
	// echKeys returns the server's ECH keys for each handshake
	echKeys func() []utls.EncryptedClientHelloKey
	// publicCert is presented when ECH is rejected (outer ClientHello)
	publicCert utls.Certificate
	innerCert  utls.Certificate
	maxVersion uint16
}

// startTestServer runs a utls server which decrypts ECH with the keys of opts.
// After a successful handshake it writes the server name it saw and closes the connection.
func startTestServer(t *testing.T, opts testServerOptions) *testServer {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	server := &testServer{addr: listener.Addr().String()}
	config := &utls.Config{
		NextProtos: []string{"h2", "http/1.1"}, // as Cloudflare
		MaxVersion: opts.maxVersion,
		GetCertificate: func(info *utls.ClientHelloInfo) (*utls.Certificate, error) {
			if info.ServerName == testInnerName {
				return &opts.innerCert, nil
			}
			return &opts.publicCert, nil
		},
		GetEncryptedClientHelloKeys: func(*utls.ClientHelloInfo) ([]utls.EncryptedClientHelloKey, error) {
			return opts.echKeys(), nil
		},
	}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				tlsConn := utls.Server(conn, config)
				server.handshakes.Add(1)
				if tlsConn.Handshake() != nil {
					return
				}
				serverName := tlsConn.ConnectionState().ServerName
				if serverName == testInnerName {
					server.innerNames.Add(1)
				}
				_, _ = tlsConn.Write([]byte(serverName))
				_ = tlsConn.Close()
			}()
		}
	}()
	return server
}

type testClient func(t *testing.T, cfg *Config, addr string, roots *x509.CertPool) error

// dialStd connects with metacubex/tls the way transport/vmess.StreamTLSConn does.
func dialStd(t *testing.T, cfg *Config, addr string, roots *x509.CertPool) error {
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tlsConfig := &tls.Config{ServerName: testInnerName, RootCAs: roots}
	if err = cfg.ClientHandle(ctx, tlsConfig); err != nil {
		t.Fatal(err)
	}
	tlsConn := tls.Client(conn, tlsConfig)
	if err = tlsConn.HandshakeContext(ctx); err != nil {
		return cfg.HandleHandshakeError(tlsConfig, err)
	}
	if !tlsConn.ConnectionState().ECHAccepted {
		t.Fatal("handshake succeeded without ECH")
	}
	return checkServerName(t, tlsConn)
}

func dialUTLS(helloID utls.ClientHelloID) testClient {
	return func(t *testing.T, cfg *Config, addr string, roots *x509.CertPool) error {
		conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		tlsConfig := &tlsC.Config{ServerName: testInnerName, RootCAs: roots}
		if err = cfg.ClientHandleUTLS(ctx, tlsConfig); err != nil {
			t.Fatal(err)
		}
		tlsConn := tlsC.UClient(conn, tlsConfig, helloID)
		if err = cfg.HandshakeUTLS(ctx, tlsConfig, tlsConn); err != nil {
			return err
		}
		if !tlsConn.ConnectionState().ECHAccepted {
			t.Fatal("handshake succeeded without ECH")
		}
		return checkServerName(t, tlsConn)
	}
}

func checkServerName(t *testing.T, conn io.Reader) error {
	serverName, err := io.ReadAll(conn)
	if err != nil && len(serverName) == 0 {
		return err
	}
	if string(serverName) != testInnerName {
		t.Fatalf("server saw server name %q, want %q", serverName, testInnerName)
	}
	return nil
}

var testClients = []struct {
	name   string
	client testClient
}{
	{"tls", dialStd},
	{"utls-chrome", dialUTLS(utls.HelloChrome_Auto)},
	{"utls-firefox", dialUTLS(utls.HelloFirefox_Auto)},
	{"utls-golang", dialUTLS(utls.HelloGolang)},
}

func staticConfig(list []byte) *Config {
	return &Config{GetEncryptedClientHelloConfigList: func(ctx context.Context, serverName string) ([]byte, error) {
		return list, nil
	}}
}

func isECHRejection(err error) (rejected bool, retryConfigList []byte) {
	var stdRejection *tls.ECHRejectionError
	if errors.As(err, &stdRejection) {
		return true, stdRejection.RetryConfigList
	}
	var uRejection *utls.ECHRejectionError
	if errors.As(err, &uRejection) {
		return true, uRejection.RetryConfigList
	}
	return false, nil
}

func cachedConfig(cfg *Config, serverName string) []byte {
	source, err := cfg.GetEncryptedClientHelloConfigList(context.Background(), serverName)
	if err != nil {
		return nil
	}
	return cfg.replacement(serverName, source)
}

// nopConn is a connection whose peer never answers.
type nopConn struct{ net.Conn }

func (nopConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (nopConn) Write(b []byte) (int, error)      { return len(b), nil }
func (nopConn) Close() error                     { return nil }
func (nopConn) SetDeadline(time.Time) error      { return nil }
func (nopConn) SetWriteDeadline(time.Time) error { return nil }

// forgetRetryConfigs drops what was learned from retry_configs in memory, as a restart does.
func forgetRetryConfigs() {
	retryConfigs.Clear()
}

// The server rotated its ECH key (config_id 0x29 -> 0x7f): the first connection is rejected
// with retry_configs, which are cached, and the next connection succeeds with them.
func TestECHRetryConfigsUpdate(t *testing.T) {
	ca := newTestCA(t)
	_, staleList := newTestECHKey(t, 0x29, true)
	currentKey, currentList := newTestECHKey(t, 0x7f, true)
	for _, tt := range testClients {
		t.Run(tt.name, func(t *testing.T) {
			forgetRetryConfigs()
			server := startTestServer(t, testServerOptions{
				echKeys:    func() []utls.EncryptedClientHelloKey { return []utls.EncryptedClientHelloKey{currentKey} },
				publicCert: ca.issue(t, testPublicName),
				innerCert:  ca.issue(t, testInnerName),
			})
			cfg := staticConfig(staleList)

			err := tt.client(t, cfg, server.addr, ca.pool)
			rejected, retryConfigList := isECHRejection(err)
			if !rejected {
				t.Fatalf("first connection: want ECH rejection, got %v", err)
			}
			if !bytes.Equal(retryConfigList, currentList) {
				t.Fatal("retry_configs do not hold the server's current ECH config")
			}
			if !IsRetryConfigsUpdated(err) {
				t.Fatalf("first connection: IsRetryConfigsUpdated(%v) = false", err)
			}
			if !bytes.Equal(cachedConfig(cfg, testInnerName), currentList) {
				t.Fatal("retry_configs were not cached for the node")
			}

			if err = tt.client(t, cfg, server.addr, ca.pool); err != nil {
				t.Fatalf("second connection: %v", err)
			}
			if got := server.innerNames.Load(); got != 1 {
				t.Fatalf("server saw the inner name in %d handshakes, want 1", got)
			}
		})
	}
}

// With a valid ECH config nothing changes: a single handshake, nothing cached.
func TestECHValidConfig(t *testing.T) {
	ca := newTestCA(t)
	currentKey, currentList := newTestECHKey(t, 0x7f, true)
	for _, tt := range testClients {
		t.Run(tt.name, func(t *testing.T) {
			forgetRetryConfigs()
			server := startTestServer(t, testServerOptions{
				echKeys:    func() []utls.EncryptedClientHelloKey { return []utls.EncryptedClientHelloKey{currentKey} },
				publicCert: ca.issue(t, testPublicName),
				innerCert:  ca.issue(t, testInnerName),
			})
			cfg := staticConfig(currentList)
			var dials int
			_, err := RetryOnRejection(context.Background(), func() (any, error) {
				dials++
				return nil, tt.client(t, cfg, server.addr, ca.pool)
			})
			if err != nil {
				t.Fatal(err)
			}
			if dials != 1 || server.handshakes.Load() != 1 {
				t.Fatalf("got %d dials and %d handshakes, want 1", dials, server.handshakes.Load())
			}
			if cachedConfig(cfg, testInnerName) != nil {
				t.Fatal("unexpected cached ECH config")
			}
		})
	}
}

// RetryOnRejection (used by adapter.Proxy) dials again at once, so the first connection succeeds.
func TestECHRetryOnRejection(t *testing.T) {
	ca := newTestCA(t)
	_, staleList := newTestECHKey(t, 0x29, true)
	currentKey, _ := newTestECHKey(t, 0x7f, true)
	for _, tt := range testClients {
		t.Run(tt.name, func(t *testing.T) {
			forgetRetryConfigs()
			server := startTestServer(t, testServerOptions{
				echKeys:    func() []utls.EncryptedClientHelloKey { return []utls.EncryptedClientHelloKey{currentKey} },
				publicCert: ca.issue(t, testPublicName),
				innerCert:  ca.issue(t, testInnerName),
			})
			cfg := staticConfig(staleList)
			var dials int
			_, err := RetryOnRejection(context.Background(), func() (any, error) {
				dials++
				return nil, tt.client(t, cfg, server.addr, ca.pool)
			})
			if err != nil {
				t.Fatal(err)
			}
			if dials != 2 {
				t.Fatalf("got %d dials, want 2", dials)
			}
		})
	}
}

// A server that sends new retry_configs on every connection is dialed at most twice,
// also when RetryOnRejection is nested (a proxy group over a proxy).
func TestECHRetryOnRejectionBounded(t *testing.T) {
	ca := newTestCA(t)
	_, staleList := newTestECHKey(t, 0x29, true)
	var mu sync.Mutex
	var configID uint8
	server := startTestServer(t, testServerOptions{
		echKeys: func() []utls.EncryptedClientHelloKey {
			mu.Lock()
			defer mu.Unlock()
			configID++
			key, _ := newTestECHKey(t, configID, true)
			return []utls.EncryptedClientHelloKey{key}
		},
		publicCert: ca.issue(t, testPublicName),
		innerCert:  ca.issue(t, testInnerName),
	})
	cfg := staticConfig(staleList)
	var dials int
	_, err := RetryOnRejection(context.Background(), func() (any, error) {
		return RetryOnRejection(context.Background(), func() (any, error) {
			dials++
			return nil, dialStd(t, cfg, server.addr, ca.pool)
		})
	})
	if rejected, _ := isECHRejection(err); !rejected {
		t.Fatalf("want ECH rejection, got %v", err)
	}
	if IsRetryConfigsUpdated(err) {
		t.Fatal("error after the retry must not ask for another retry")
	}
	if dials != 2 {
		t.Fatalf("got %d dials, want 2", dials)
	}
}

// A server that rejects ECH without retry_configs (ECH turned off): the connection fails,
// nothing is cached, and no connection is made with the inner name in plaintext SNI.
func TestECHRejectedWithoutRetryConfigs(t *testing.T) {
	ca := newTestCA(t)
	_, staleList := newTestECHKey(t, 0x29, true)
	for _, tt := range testClients {
		for _, keys := range []struct {
			name string
			keys []utls.EncryptedClientHelloKey
		}{
			{"no-ech", nil},
			{"no-retry-configs", []utls.EncryptedClientHelloKey{func() utls.EncryptedClientHelloKey {
				key, _ := newTestECHKey(t, 0x7f, false)
				return key
			}()}},
		} {
			t.Run(tt.name+"/"+keys.name, func(t *testing.T) {
				server := startTestServer(t, testServerOptions{
					echKeys:    func() []utls.EncryptedClientHelloKey { return keys.keys },
					publicCert: ca.issue(t, testPublicName),
					innerCert:  ca.issue(t, testInnerName),
				})
				cfg := staticConfig(staleList)
				var dials int
				_, err := RetryOnRejection(context.Background(), func() (any, error) {
					dials++
					return nil, tt.client(t, cfg, server.addr, ca.pool)
				})
				rejected, retryConfigList := isECHRejection(err)
				if !rejected || len(retryConfigList) != 0 {
					t.Fatalf("want ECH rejection without retry_configs, got %v", err)
				}
				if IsRetryConfigsUpdated(err) || dials != 1 {
					t.Fatalf("unexpected retry: %d dials", dials)
				}
				if cachedConfig(cfg, testInnerName) != nil {
					t.Fatal("unexpected cached ECH config")
				}
				if server.innerNames.Load() != 0 {
					t.Fatal("server saw the inner name")
				}
			})
		}
	}
}

// retry_configs are only trusted if the server certificate is valid for the public name.
func TestECHRetryConfigsUntrustedCertificate(t *testing.T) {
	ca := newTestCA(t)
	otherCA := newTestCA(t)
	_, staleList := newTestECHKey(t, 0x29, true)
	currentKey, _ := newTestECHKey(t, 0x7f, true)
	for _, tt := range testClients {
		for _, cert := range []struct {
			name string
			cert func() utls.Certificate
		}{
			{"unknown-ca", func() utls.Certificate { return otherCA.issue(t, testPublicName) }},
			// valid for the inner name only, which is what utls itself would check
			{"inner-name-cert", func() utls.Certificate { return ca.issue(t, testInnerName) }},
		} {
			t.Run(tt.name+"/"+cert.name, func(t *testing.T) {
				server := startTestServer(t, testServerOptions{
					echKeys:    func() []utls.EncryptedClientHelloKey { return []utls.EncryptedClientHelloKey{currentKey} },
					publicCert: cert.cert(),
					innerCert:  ca.issue(t, testInnerName),
				})
				cfg := staticConfig(staleList)
				err := tt.client(t, cfg, server.addr, ca.pool)
				if err == nil {
					t.Fatal("connection succeeded")
				}
				if IsRetryConfigsUpdated(err) || cachedConfig(cfg, testInnerName) != nil {
					t.Fatalf("retry_configs from an unverified server were accepted: %v", err)
				}
			})
		}
	}
}

// A server (or an attacker) that ignores ECH and answers the outer ClientHello with TLS 1.2
// must not get a connection without ECH. (Both TLS libraries only offer TLS 1.3 when ECH is
// configured; utlsRejectionVerify relies on a rejected handshake never completing.)
func TestECHTLS12Rejected(t *testing.T) {
	ca := newTestCA(t)
	_, currentList := newTestECHKey(t, 0x7f, true)
	for _, tt := range testClients {
		t.Run(tt.name, func(t *testing.T) {
			forgetRetryConfigs()
			server := startTestServer(t, testServerOptions{
				echKeys:    func() []utls.EncryptedClientHelloKey { return nil },
				publicCert: ca.issue(t, testPublicName),
				innerCert:  ca.issue(t, testInnerName),
				maxVersion: utls.VersionTLS12,
			})
			cfg := staticConfig(currentList)
			err := tt.client(t, cfg, server.addr, ca.pool)
			if err == nil {
				t.Fatal("TLS 1.2 handshake succeeded with ECH configured")
			}
			if cachedConfig(cfg, testInnerName) != nil {
				t.Fatal("unexpected cached ECH config")
			}
		})
	}
}

// QUIC (Hysteria2, TUIC, xhttp/TrustTunnel HTTP/3) handles rejection through HandleQUICDial,
// for both plain and 0-RTT (early) dialing.
func TestECHRetryConfigsQUIC(t *testing.T) {
	ca := newTestCA(t)
	_, staleList := newTestECHKey(t, 0x29, true)
	currentKey, currentList := newTestECHKey(t, 0x7f, true)
	toStd := func(cert utls.Certificate) tls.Certificate {
		return tls.Certificate{Certificate: cert.Certificate, PrivateKey: cert.PrivateKey}
	}
	publicCert, innerCert := toStd(ca.issue(t, testPublicName)), toStd(ca.issue(t, testInnerName))
	serverConfig := &tls.Config{
		NextProtos: []string{"test"},
		GetCertificate: func(info *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if info.ServerName == testInnerName {
				return &innerCert, nil
			}
			return &publicCert, nil
		},
		EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{{
			Config: currentKey.Config, PrivateKey: currentKey.PrivateKey, SendAsRetry: true,
		}},
	}
	listener, err := quic.ListenAddr("127.0.0.1:0", serverConfig, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept(context.Background())
			if err != nil {
				return
			}
			go func() {
				<-conn.HandshakeComplete()
				<-conn.Context().Done()
			}()
		}
	}()

	for _, early := range []bool{false, true} {
		t.Run(map[bool]string{false: "dial", true: "dial-early"}[early], func(t *testing.T) {
			forgetRetryConfigs()
			cfg := staticConfig(staleList)
			dial := func() (*quic.Conn, error) {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				tlsConfig := &tls.Config{ServerName: testInnerName, RootCAs: ca.pool, NextProtos: []string{"test"}}
				if err := cfg.ClientHandle(ctx, tlsConfig); err != nil {
					t.Fatal(err)
				}
				var conn *quic.Conn
				var err error
				if early {
					conn, err = quic.DialAddrEarly(ctx, listener.Addr().String(), tlsConfig, nil)
				} else {
					conn, err = quic.DialAddr(ctx, listener.Addr().String(), tlsConfig, nil)
				}
				return conn, cfg.HandleQUICDial(tlsConfig, conn, err)
			}

			conn, err := dial()
			if err == nil {
				// 0-RTT dialing may return before the handshake is done; it then fails in the background
				select {
				case <-conn.HandshakeComplete():
					t.Fatal("handshake with a stale ECH config succeeded")
				case <-conn.Context().Done():
				}
			} else if rejected, _ := isECHRejection(err); !rejected || !IsRetryConfigsUpdated(err) {
				t.Fatalf("want ECH rejection with retry_configs, got %v", err)
			}
			for deadline := time.Now().Add(2 * time.Second); cachedConfig(cfg, testInnerName) == nil && time.Now().Before(deadline); {
				time.Sleep(10 * time.Millisecond)
			}
			if !bytes.Equal(cachedConfig(cfg, testInnerName), currentList) {
				t.Fatal("retry_configs were not cached")
			}

			conn, err = dial()
			if err != nil {
				t.Fatal(err)
			}
			<-conn.HandshakeComplete()
			if state := conn.ConnectionState().TLS; !state.ECHAccepted || state.ServerName != testInnerName {
				t.Fatalf("ECH accepted: %v, server name %q", state.ECHAccepted, state.ServerName)
			}
			_ = conn.CloseWithError(0, "")
		})
	}
}

// The warning about updated retry_configs carries the new config in the format of
// ech-opts config, so the configuration can be updated with it.
func TestECHRetryConfigsLog(t *testing.T) {
	_, staleList := newTestECHKey(t, 0x29, true)
	_, currentList := newTestECHKey(t, 0x7f, true)
	sub := log.Subscribe()
	defer log.UnSubscribe(sub)
	cfg := staticConfig(staleList)
	_ = cfg.HandleHandshakeError(&tls.Config{ServerName: testInnerName, EncryptedClientHelloConfigList: staleList}, &tls.ECHRejectionError{RetryConfigList: currentList})
	want := "new ech-opts config: " + base64.StdEncoding.EncodeToString(currentList)
	timeout := time.After(time.Second)
	for {
		select {
		case event := <-sub:
			if strings.Contains(event.Payload, "ECH config rejected by server, updated from retry_configs") {
				if !strings.Contains(event.Payload, want) {
					t.Fatalf("log %q does not contain %q", event.Payload, want)
				}
				return
			}
		case <-timeout:
			t.Fatal("no log about the updated ECH config")
		}
	}
}

type memoryStore struct {
	mu         sync.Mutex
	data       map[string][]byte
	gets, sets atomic.Int32
}

func (s *memoryStore) GetECHRetryConfigs(key []byte) []byte {
	s.gets.Add(1)
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.data[string(key)]
}

func (s *memoryStore) SetECHRetryConfigs(key []byte, echConfigList []byte) {
	s.sets.Add(1)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data[string(key)] = echConfigList
}

// A server that rejects ECH answers the ALPN of the outer ClientHello, which is the one of the
// browser and not of the configuration. Cloudflare selects h2, also if the node uses another
// protocol (WebSocket: http/1.1) or none.
func TestECHRejectionALPN(t *testing.T) {
	ca := newTestCA(t)
	for _, fingerprint := range []string{"chrome", "chrome120", "firefox", "firefox120"} {
		for _, nextProtos := range [][]string{nil, {"http/1.1"}, {"h2"}, {"h2", "http/1.1"}} {
			fingerprint, nextProtos := fingerprint, nextProtos
			t.Run(fmt.Sprintf("%s/%v", fingerprint, nextProtos), func(t *testing.T) {
				forgetRetryConfigs()
				key, _ := newTestECHKey(t, 0x7f, true)
				_, staleList := newTestECHKey(t, 0x29, true)
				server := startTestServer(t, testServerOptions{
					echKeys:    func() []utls.EncryptedClientHelloKey { return []utls.EncryptedClientHelloKey{key} },
					publicCert: ca.issue(t, testPublicName),
					innerCert:  ca.issue(t, testInnerName),
				})
				cfg := staticConfig(staleList)
				dial := func() (string, error) {
					conn, err := net.DialTimeout("tcp", server.addr, 5*time.Second)
					if err != nil {
						t.Fatal(err)
					}
					defer conn.Close()
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer cancel()
					tlsConfig := &tlsC.Config{ServerName: testInnerName, RootCAs: ca.pool, NextProtos: nextProtos}
					if err = cfg.ClientHandleUTLS(ctx, tlsConfig); err != nil {
						t.Fatal(err)
					}
					helloID, _ := tlsC.GetFingerprint(fingerprint)
					tlsConn := tlsC.UClient(conn, tlsConfig, helloID)
					err = cfg.HandshakeUTLS(ctx, tlsConfig, tlsConn)
					return tlsConn.ConnectionState().NegotiatedProtocol, err
				}
				if _, err := dial(); !IsRetryConfigsUpdated(err) {
					t.Fatalf("first connection: %v", err)
				}
				want := "" // the protocol for the connection is still the one configured
				if len(nextProtos) > 0 {
					want = nextProtos[0]
				}
				if protocol, err := dial(); err != nil || protocol != want {
					t.Fatalf("second connection: protocol %q, want %q, %v", protocol, want, err)
				}
			})
		}
	}
}
