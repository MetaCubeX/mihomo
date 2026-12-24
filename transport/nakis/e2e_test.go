package nakis

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	stdtls "crypto/tls"

	"github.com/metacubex/mihomo/transport/nakis/internal/secure"
	metatls "github.com/metacubex/tls"
)

func mustKey(t *testing.T) (string, []byte) {
	t.Helper()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	raw[0] |= 1
	return base64.RawURLEncoding.EncodeToString(raw), raw
}

func testCert(t *testing.T) (cert, key, pin string) {
	t.Helper()
	certPEM, keyPEM, pin, err := secure.HatchCert("127.0.0.1", "localhost")
	if err != nil {
		t.Fatal(err)
	}
	return string(certPEM), string(keyPEM), pin
}

type testHandler struct {
	mu      sync.Mutex
	targets []string
}

func (h *testHandler) HandleTCP(ctx context.Context, target string, conn net.Conn) {
	h.mu.Lock()
	h.targets = append(h.targets, target)
	h.mu.Unlock()
	up, err := net.DialTimeout("tcp", target, 3*time.Second)
	if err != nil {
		_ = conn.Close()
		return
	}
	defer up.Close()
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(up, conn)
		if cw, ok := up.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(conn, up)
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	<-done
	_ = conn.Close()
	_ = up.Close()
}

func (h *testHandler) HandleUDP(ctx context.Context, remote net.Addr, conn net.PacketConn) {
	buf := make([]byte, 65535)
	for {
		n, addr, err := conn.ReadFrom(buf)
		if err != nil {
			return
		}
		if _, err := conn.WriteTo(buf[:n], addr); err != nil {
			return
		}
	}
}

func startTestServer(t *testing.T, cfg ServerConfig, h Handler) (addr string) {
	t.Helper()
	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ctx, ln, h)
	}()
	t.Cleanup(func() {
		cancel()
		_ = ln.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
	})
	return ln.Addr().String()
}

func startTCPEcho(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().String(), func() {
		_ = ln.Close()
		wg.Wait()
	}
}

func startTLSEcho(t *testing.T, cert, key string) (string, func()) {
	t.Helper()
	certificate, err := stdtls.X509KeyPair([]byte(cert), []byte(key))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := stdtls.Listen("tcp", "127.0.0.1:0", &stdtls.Config{
		Certificates: []stdtls.Certificate{certificate},
		MinVersion:   stdtls.VersionTLS13,
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func echoRoundTrip(t *testing.T, conn net.Conn, size int) {
	t.Helper()
	payload := make([]byte, size)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = conn.Write(payload)
	}()
	got := make([]byte, size)
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	wg.Wait()
	if !bytes.Equal(payload, got) {
		t.Fatalf("echo payload mismatch of %d bytes", size)
	}
}

func TestParseKeyAndShape(t *testing.T) {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i + 1)
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		text := enc.EncodeToString(raw)
		got, err := ParseKey(text)
		if err != nil {
			t.Fatalf("ParseKey(%q): %v", text, err)
		}
		if !bytes.Equal(got, raw) {
			t.Fatalf("ParseKey(%q) decoded wrong bytes", text)
		}
	}
	zero := base64.StdEncoding.EncodeToString(make([]byte, 32))
	for _, tc := range []struct {
		text string
		want string
	}{
		{"", "key is empty"},
		{"bad!", "invalid base64"},
		{base64.StdEncoding.EncodeToString(make([]byte, 31)), "want 32 bytes, got 31"},
		{zero, "key must not be all zero"},
	} {
		_, err := ParseKey(tc.text)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("ParseKey(%q) error = %v, want %q", tc.text, err, tc.want)
		}
	}
	if _, err := ParseShape("1-5,300-900"); err != nil {
		t.Fatalf("ParseShape valid: %v", err)
	}
	if _, err := ParseShape("0-5"); err == nil {
		t.Fatal("shape 0-5 accepted")
	}
	if _, err := ParseShape("10-5"); err == nil {
		t.Fatal("shape 10-5 accepted")
	}
	if _, err := ParseShape("1-5,2-6,3-7,4-8,5-9,6-10,7-11,8-12,9-13"); err == nil {
		t.Fatal("9 ranges accepted")
	}
}

func TestClientConfigValidation(t *testing.T) {
	key, _ := mustKey(t)
	_, _, pin := testCert(t)
	base := func() ClientConfig {
		return ClientConfig{Server: []string{"127.0.0.1:8443"}, Key: key}
	}
	cases := []struct {
		name   string
		mod    func(*ClientConfig)
		substr string
	}{
		{"missing server", func(c *ClientConfig) { c.Server = nil }, "server is required"},
		{"empty key", func(c *ClientConfig) { c.Key = "" }, "key is empty"},
		{"short key", func(c *ClientConfig) { c.Key = base64.StdEncoding.EncodeToString(make([]byte, 31)) }, "want 32 bytes"},
		{"zero key", func(c *ClientConfig) { c.Key = base64.StdEncoding.EncodeToString(make([]byte, 32)) }, "must not be all zero"},
		{"tls needs sni or pin", func(c *ClientConfig) {}, "tls needs"},
		{"bad security", func(c *ClientConfig) { c.SNI = "example.com"; c.Security = "bogus" }, "security must be"},
		{"ech without sni", func(c *ClientConfig) { c.Pins = []string{pin}; c.ECHConfig = []byte{1, 2, 3, 4} }, "ech needs"},
		{"enc forbids tls fields", func(c *ClientConfig) { c.Security = "enc"; c.SNI = "example.com" }, "TLS fields are not supported"},
		{"bad max carriers", func(c *ClientConfig) { c.SNI = "example.com"; c.MaxCarriers = 257 }, "max_carriers must be"},
		{"bad window", func(c *ClientConfig) { c.SNI = "example.com"; c.Window = 1024 }, "window must be"},
		{"bad max window", func(c *ClientConfig) { c.SNI = "example.com"; c.Window = 262144; c.MaxWindow = 1024 }, "max_window must be"},
		{"bad send tail", func(c *ClientConfig) { c.SNI = "example.com"; c.SendPack = 2048; c.SendTail = 2048 }, "send_tail must be"},
		{"bad shape", func(c *ClientConfig) { c.SNI = "example.com"; c.ShapeUp = [][2]int{{5, 1}} }, "shape_up range invalid"},
		{"bad doh", func(c *ClientConfig) { c.SNI = "example.com"; c.DoH = []string{"http://1.1.1.1/dns-query"} }, "must be an https:// URL"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base()
			tc.mod(&cfg)
			_, err := NewClient(cfg)
			if err == nil || !strings.Contains(err.Error(), tc.substr) {
				t.Fatalf("NewClient error = %v, want substring %q", err, tc.substr)
			}
		})
	}
}

func TestServerConfigValidation(t *testing.T) {
	key, _ := mustKey(t)
	cert, certKey, _ := testCert(t)
	tlsCfg, err := BuildServerTLS(TLSServerOptions{Certificate: cert, PrivateKey: certKey})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewServer(ServerConfig{Key: key, Security: "tls"}); err == nil || !strings.Contains(err.Error(), "certificate and private-key") {
		t.Fatalf("missing TLS config error = %v", err)
	}
	if _, err := NewServer(ServerConfig{Key: key, Security: "enc", TLSConfig: tlsCfg}); err == nil || !strings.Contains(err.Error(), "TLS fields are not supported") {
		t.Fatalf("enc with TLS error = %v", err)
	}
	if _, err := NewServer(ServerConfig{Key: "", Security: "tls", TLSConfig: tlsCfg}); err == nil || !strings.Contains(err.Error(), "key is empty") {
		t.Fatalf("empty key error = %v", err)
	}
	if _, err := NewServer(ServerConfig{Key: key, Security: "bogus", TLSConfig: tlsCfg}); err == nil || !strings.Contains(err.Error(), "security must be") {
		t.Fatalf("bad security error = %v", err)
	}
	if _, err := NewServer(ServerConfig{Key: key, Security: "enc"}); err != nil {
		t.Fatalf("enc server rejected: %v", err)
	}
}

func TestTLSRoundTrip(t *testing.T) {
	key, _ := mustKey(t)
	cert, certKey, pin := testCert(t)
	echoAddr, stopEcho := startTCPEcho(t)
	defer stopEcho()
	tlsCfg, err := BuildServerTLS(TLSServerOptions{Certificate: cert, PrivateKey: certKey})
	if err != nil {
		t.Fatal(err)
	}
	h := &testHandler{}
	addr := startTestServer(t, ServerConfig{Key: key, Security: "tls", TLSConfig: tlsCfg}, h)
	cli, err := NewClient(ClientConfig{
		Server: []string{addr},
		Key:    key,
		SNI:    "localhost",
		Pins:   []string{pin},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer cli.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	host, portStr, _ := net.SplitHostPort(echoAddr)
	var port uint16
	_, _ = fmt.Sscan(portStr, &port)
	conn2, err := cli.DialTCP(ctx, host, port)
	if err != nil {
		t.Fatalf("DialTCP: %v", err)
	}
	echoRoundTrip(t, conn2, 256<<10)
	_ = conn2.Close()
	h.mu.Lock()
	targets := append([]string(nil), h.targets...)
	h.mu.Unlock()
	found := false
	for _, target := range targets {
		if target == echoAddr {
			found = true
		}
	}
	if !found {
		t.Fatalf("handler targets %v missing %s", targets, echoAddr)
	}
}

func TestTLSOverNakisAndLargeData(t *testing.T) {
	key, _ := mustKey(t)
	cert, certKey, pin := testCert(t)
	tlsSrvAddr, stopTLS := startTLSEcho(t, cert, certKey)
	defer stopTLS()
	tlsCfg, err := BuildServerTLS(TLSServerOptions{Certificate: cert, PrivateKey: certKey})
	if err != nil {
		t.Fatal(err)
	}
	addr := startTestServer(t, ServerConfig{Key: key, Security: "tls", TLSConfig: tlsCfg}, &testHandler{})
	cli, err := NewClient(ClientConfig{Server: []string{addr}, Key: key, SNI: "localhost", Pins: []string{pin}})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	host, portStr, _ := net.SplitHostPort(tlsSrvAddr)
	var port uint16
	_, _ = fmt.Sscan(portStr, &port)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	nconn, err := cli.DialTCP(ctx, host, port)
	if err != nil {
		t.Fatal(err)
	}
	tc := stdtls.Client(nconn, &stdtls.Config{ServerName: "localhost", InsecureSkipVerify: true, MinVersion: stdtls.VersionTLS13})
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = nconn.Close()
		t.Fatalf("TLS handshake over Nakis: %v", err)
	}
	echoRoundTrip(t, tc, 512<<10)
	_ = tc.Close()
}

func TestConcurrentStreams(t *testing.T) {
	key, _ := mustKey(t)
	cert, certKey, pin := testCert(t)
	echoAddr, stopEcho := startTCPEcho(t)
	defer stopEcho()
	tlsCfg, err := BuildServerTLS(TLSServerOptions{Certificate: cert, PrivateKey: certKey})
	if err != nil {
		t.Fatal(err)
	}
	addr := startTestServer(t, ServerConfig{Key: key, Security: "tls", TLSConfig: tlsCfg}, &testHandler{})
	cli, err := NewClient(ClientConfig{
		Server: []string{addr}, Key: key, SNI: "localhost", Pins: []string{pin},
		MaxCarriers: 4, MaxStreams: 64,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	host, portStr, _ := net.SplitHostPort(echoAddr)
	var port uint16
	_, _ = fmt.Sscan(portStr, &port)
	var wg sync.WaitGroup
	errCh := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			conn, err := cli.DialTCP(ctx, host, port)
			if err != nil {
				errCh <- err
				return
			}
			defer conn.Close()
			buf := make([]byte, 32<<10)
			if _, err := rand.Read(buf); err != nil {
				errCh <- err
				return
			}
			go func() { _, _ = conn.Write(buf) }()
			got := make([]byte, len(buf))
			if _, err := io.ReadFull(conn, got); err != nil {
				errCh <- err
				return
			}
			if !bytes.Equal(buf, got) {
				errCh <- errors.New("payload mismatch")
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

func TestUDPRoundTrip(t *testing.T) {
	for _, security := range []string{"tls", "enc"} {
		t.Run(security, func(t *testing.T) {
			key, _ := mustKey(t)
			var tlsCfg *metatls.Config
			var clientCfg ClientConfig
			clientCfg.Server = []string{}
			if security == "tls" {
				cert, certKey, pin := testCert(t)
				var err error
				tlsCfg, err = BuildServerTLS(TLSServerOptions{Certificate: cert, PrivateKey: certKey})
				if err != nil {
					t.Fatal(err)
				}
				clientCfg.SNI = "localhost"
				clientCfg.Pins = []string{pin}
			}
			addr := startTestServer(t, ServerConfig{Key: key, Security: security, TLSConfig: tlsCfg}, &testHandler{})
			clientCfg.Server = []string{addr}
			clientCfg.Key = key
			clientCfg.Security = security
			cli, err := NewClient(clientCfg)
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			defer cli.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			pc, err := cli.ListenPacket(ctx)
			if err != nil {
				t.Fatalf("ListenPacket: %v", err)
			}
			defer pc.Close()
			wantAddr := uotAddr{host: "example.com", port: 5353}
			for i := 0; i < 2; i++ {
				payload := []byte(fmt.Sprintf("hello udp %d", i))
				if _, err := pc.WriteTo(payload, wantAddr); err != nil {
					t.Fatalf("WriteTo: %v", err)
				}
				_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
				buf := make([]byte, 2048)
				n, from, err := pc.ReadFrom(buf)
				if err != nil {
					t.Fatalf("ReadFrom: %v", err)
				}
				if string(buf[:n]) != string(payload) {
					t.Fatalf("got %q want %q", buf[:n], payload)
				}
				host, port, err := hostPortOf(from)
				if err != nil || host != wantAddr.host || port != wantAddr.port {
					t.Fatalf("from = %v (%q, %d, %v)", from, host, port, err)
				}
			}
			// Oversized datagrams are dropped like the reference client.
			big := make([]byte, 32<<10)
			if n, err := pc.WriteTo(big, wantAddr); err != nil || n != len(big) {
				t.Fatalf("oversized WriteTo = %d, %v", n, err)
			}
			_ = pc.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
			if _, _, err := pc.ReadFrom(make([]byte, 1024)); err == nil {
				t.Fatal("oversized datagram unexpectedly delivered")
			}
		})
	}
}

func TestWrongKeyAndWrongPin(t *testing.T) {
	key, _ := mustKey(t)
	otherKey, _ := mustKey(t)
	cert, certKey, pin := testCert(t)
	tlsCfg, err := BuildServerTLS(TLSServerOptions{Certificate: cert, PrivateKey: certKey})
	if err != nil {
		t.Fatal(err)
	}
	addr := startTestServer(t, ServerConfig{Key: key, Security: "tls", TLSConfig: tlsCfg}, &testHandler{})
	for _, tc := range []struct {
		name string
		cfg  ClientConfig
	}{
		{"wrong key", ClientConfig{Server: []string{addr}, Key: otherKey, SNI: "localhost", Pins: []string{pin}}},
		{"wrong pin", ClientConfig{Server: []string{addr}, Key: key, SNI: "localhost", Pins: []string{strings.Repeat("0", 64)}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cli, err := NewClient(tc.cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer cli.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
			defer cancel()
			conn, err := cli.DialTCP(ctx, "example.com", 80)
			if err == nil {
				_ = conn.Close()
				t.Fatal("DialTCP unexpectedly succeeded")
			}
		})
	}
}

func startHalfCloseSink(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				data, _ := io.ReadAll(c)
				_, _ = fmt.Fprintf(c, "got:%d", len(data))
			}()
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func TestHalfClose(t *testing.T) {
	key, _ := mustKey(t)
	cert, certKey, pin := testCert(t)
	sinkAddr, stopSink := startHalfCloseSink(t)
	defer stopSink()
	tlsCfg, err := BuildServerTLS(TLSServerOptions{Certificate: cert, PrivateKey: certKey})
	if err != nil {
		t.Fatal(err)
	}
	addr := startTestServer(t, ServerConfig{Key: key, Security: "tls", TLSConfig: tlsCfg}, &testHandler{})
	cli, err := NewClient(ClientConfig{Server: []string{addr}, Key: key, SNI: "localhost", Pins: []string{pin}})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	host, portStr, _ := net.SplitHostPort(sinkAddr)
	var port int
	if _, err := fmt.Sscan(portStr, &port); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := cli.DialTCP(ctx, host, uint16(port))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("half-close-payload")); err != nil {
		t.Fatal(err)
	}
	cw, ok := conn.(interface{ CloseWrite() error })
	if !ok {
		t.Fatal("DialTCP connection does not expose CloseWrite")
	}
	if err := cw.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	response, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read half-close response: %v", err)
	}
	if string(response) != "got:18" {
		t.Fatalf("half-close response = %q", response)
	}
}
