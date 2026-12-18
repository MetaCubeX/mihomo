package nakis

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/metacubex/mihomo/transport/nakis/internal/protocol"
)

func makeCert(t *testing.T) (certFile, keyFile, pin string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	pin = hex.EncodeToString(sum[:])
	// pin is SPKI, not raw cert: recompute from parsed leaf.
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	sum = sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	pin = hex.EncodeToString(sum[:])
	home, _ := os.UserHomeDir()
	base := filepath.Join(home, ".config", "mihomo")
	if err := os.MkdirAll(base, 0755); err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(base, "nakis-test-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	certFile = filepath.Join(dir, "cert.pem")
	keyFile = filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile, pin
}

type echoHandler struct{}

func (echoHandler) HandleTCP(ctx context.Context, target string, conn net.Conn) {
	up, err := net.Dial("tcp", target)
	if err != nil {
		_ = conn.Close()
		return
	}
	defer up.Close()
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(up, conn)
		if h, ok := up.(interface{ CloseWrite() error }); ok {
			_ = h.CloseWrite()
		}
		close(done)
	}()
	_, _ = io.Copy(conn, up)
	<-done
	_ = conn.Close()
}

func (echoHandler) HandleUDP(ctx context.Context, remote net.Addr, conn net.PacketConn) {
	buf := make([]byte, 65535)
	for {
		n, addr, err := conn.ReadFrom(buf)
		if err != nil {
			return
		}
		_, _ = conn.WriteTo(buf[:n], addr)
	}
}

func TestClientServerTCPandUDP(t *testing.T) {
	certFile, keyFile, pin := makeCert(t)
	tlsCfg, err := BuildServerTLS(TLSServerOptions{Certificate: certFile, PrivateKey: keyFile})
	if err != nil {
		t.Fatal(err)
	}
	uuid := "00112233-4455-6677-8899-aabbccddeeff"
	srv, err := NewServer(ServerConfig{UUID: uuid, TLSConfig: tlsCfg, MaxStreams: 64, SendPack: 16 << 10, ShapeUp: [][2]int{{120, 300}, {300, 900}}})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go srv.Serve(ctx, ln, echoHandler{})
	defer ln.Close()

	// TCP backend echo
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	go func() {
		for {
			c, err := backend.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 32<<10)
				for {
					n, err := c.Read(buf)
					if n > 0 {
						if _, werr := c.Write(buf[:n]); werr != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			}(c)
		}
	}()

	client, err := NewClient(ClientConfig{
		Server: []string{ln.Addr().String()}, UUID: uuid, SNI: "localhost", Pins: []string{pin},
		DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		MaxCarriers: 2, MaxStreams: 16, SendPack: 12 << 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	dctx, dcancel := context.WithTimeout(ctx, 8*time.Second)
	conn, err := client.DialTCP(dctx, "127.0.0.1", uint16(backend.Addr().(*net.TCPAddr).Port))
	dcancel()
	if err != nil {
		t.Fatalf("dial tcp: %v", err)
	}
	payload := make([]byte, 200000)
	for i := range payload {
		payload[i] = byte(i * 31)
	}
	go func() {
		_, _ = conn.Write(payload)
		if h, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = h.CloseWrite()
		}
	}()
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read tcp: %v", err)
	}
	if len(got) != len(payload) {
		t.Fatalf("echo length %d want %d", len(got), len(payload))
	}
	for i := range payload {
		if got[i] != payload[i] {
			t.Fatalf("echo mismatch at %d", i)
		}
	}
	_ = conn.Close()

	// UDP/UoT echo
	pc, err := client.ListenPacket(ctx)
	if err != nil {
		t.Fatalf("listen packet: %v", err)
	}
	defer pc.Close()
	to := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5353}
	if _, err := pc.WriteTo([]byte("hello-uot"), to); err != nil {
		t.Fatalf("udp write: %v", err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 1024)
	n, from, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("udp read: %v", err)
	}
	if string(buf[:n]) != "hello-uot" {
		t.Fatalf("udp echo %q", buf[:n])
	}
	if hp, _, err := net.SplitHostPort(from.String()); err != nil || hp != "127.0.0.1" {
		t.Fatalf("udp source %v", from)
	}
}

func TestWrongUUIDRejected(t *testing.T) {
	certFile, keyFile, pin := makeCert(t)
	tlsCfg, err := BuildServerTLS(TLSServerOptions{Certificate: certFile, PrivateKey: keyFile})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(ServerConfig{UUID: "00112233-4455-6677-8899-aabbccddeeff", TLSConfig: tlsCfg})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go srv.Serve(ctx, ln, echoHandler{})
	defer ln.Close()
	client, err := NewClient(ClientConfig{
		Server: []string{ln.Addr().String()}, UUID: "ffeeddcc-bbaa-9988-7766-554433221100",
		SNI: "localhost", Pins: []string{pin}, DialContext: (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ctx2, cancel2 := context.WithTimeout(ctx, 3*time.Second)
	defer cancel2()
	if _, err := client.DialTCP(ctx2, "example.com", uint16(80)); err == nil {
		t.Fatal("wrong uuid should not connect")
	}
	_ = protocol.Cozy
}
