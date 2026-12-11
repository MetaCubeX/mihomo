package nakis

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/tls"
)

const testUUID = "6c1c4a52-3b8e-4d9a-9a52-0d4f5f0f7a11"

type echoHandler struct {
	tcp atomic.Int32
	udp atomic.Int32
}

func (h *echoHandler) HandleTCP(ctx context.Context, target string, conn net.Conn) {
	h.tcp.Add(1)
	defer conn.Close()
	buf := make([]byte, 4096)
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			if _, werr := conn.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func (h *echoHandler) HandleUDP(ctx context.Context, remote net.Addr, conn net.PacketConn) {
	h.udp.Add(1)
	defer conn.Close()
	buf := make([]byte, 0xFFFF)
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

type countListener struct {
	net.Listener
	n atomic.Int32
}

func (l *countListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.n.Add(1)
	}
	return c, err
}

type testVPS struct {
	srv  *Server
	ln   *countListener
	h    *echoHandler
	addr string
	stop context.CancelFunc
}

func (v *testVPS) close() {
	v.stop()
	_ = v.ln.Close()
}

func startVPS(t *testing.T, useTLS, udp bool) (*testVPS, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cl := &countListener{Listener: ln}
	var tlsCfg *tls.Config
	pin := ""
	if useTLS {
		certPEM, keyPEM, p := genCert(t)
		pin = p
		tlsCfg, err = BuildServerTLS(TLSServerOptions{Certificate: certPEM, PrivateKey: keyPEM})
		if err != nil {
			t.Fatal(err)
		}
	}
	srv, err := NewServer(ServerConfig{
		UUID:             testUUID,
		TLS:              useTLS,
		TLSConfig:        tlsCfg,
		HandshakeTimeout: 3 * time.Second,
		IdleTimeout:      10 * time.Second,
		ShutdownTimeout:  time.Second,
		HalfCloseTimeout: 5 * time.Second,
		SendPack:         32 << 10,
		SendTail:         512,
		SendQuiet:        0,
		UDP:              udp,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	h := &echoHandler{}
	go func() {
		_ = srv.Serve(ctx, cl, h)
	}()
	v := &testVPS{srv: srv, ln: cl, h: h, addr: ln.Addr().String(), stop: cancel}
	t.Cleanup(v.close)
	return v, pin
}

func newTestClient(t *testing.T, addr string, useTLS bool, pin string) *Client {
	return newTestClientMode(t, addr, useTLS, pin, "tcp", "tls")
}

func newTestClientMode(t *testing.T, addr string, useTLS bool, pin, transport, security string) *Client {
	t.Helper()
	c, err := NewClient(ClientConfig{
		Server:           []string{addr},
		UUID:             testUUID,
		TLS:              useTLS,
		SNI:              "nakis.test",
		Pins:             []string{pin},
		DialContext:      (&net.Dialer{Timeout: 3 * time.Second}).DialContext,
		RaceCount:        2,
		PoolLo:           1,
		PoolHi:           4,
		PoolMaxAge:       30 * time.Second,
		PoolMaxUses:      8,
		DialTimeout:      3 * time.Second,
		HandshakeTimeout: 3 * time.Second,
		SendPack:         8 << 10,
		SendTail:         512,
		SendQuiet:        0,
		ShapeWait:        5 * time.Millisecond,
		HalfCloseTimeout: 5 * time.Second,
		Transport:        transport,
		Security:         security,
		WSPath:           "/nakis",
		noWarm:           true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}
func genCert(t *testing.T) (certPEM, keyPEM, pin string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "nakis.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{"nakis.test"},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})),
		PinOf(leaf)
}

func echoRound(t *testing.T, c *Client, payload []byte) {
	t.Helper()
	conn, err := c.DialTCP(context.Background(), "echo.test", 80)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		if err := cw.CloseWrite(); err != nil {
			t.Fatal(err)
		}
	} else {
		t.Fatal("connection cannot half close")
	}
	got, err := io.ReadAll(conn.(io.Reader))
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if len(got) != len(payload) {
		t.Fatalf("echoed %d of %d bytes", len(got), len(payload))
	}
	for i := range payload {
		if got[i] != payload[i] {
			t.Fatalf("echo differs at %d", i)
		}
	}
}

func TestEchoPlain(t *testing.T) {
	v, _ := startVPS(t, false, true)
	c := newTestClient(t, v.addr, false, "")
	echoRound(t, c, []byte("hello nakis"))
}

func TestEchoTLS(t *testing.T) {
	v, pin := startVPS(t, true, true)
	c := newTestClient(t, v.addr, true, pin)
	echoRound(t, c, []byte("hello tls"))
}

func TestEchoReuse(t *testing.T) {
	v, _ := startVPS(t, false, true)
	c := newTestClient(t, v.addr, false, "")
	big := make([]byte, 200<<10)
	for i := range big {
		big[i] = byte(i * 7)
	}
	for i := 0; i < 3; i++ {
		echoRound(t, c, big[i*100:])
	}
	time.Sleep(100 * time.Millisecond)
	if n := v.ln.n.Load(); n != 1 {
		t.Fatalf("server accepted %d tunnels, want 1", n)
	}
}

func TestNUDPEcho(t *testing.T) {
	v, _ := startVPS(t, false, true)
	c := newTestClient(t, v.addr, false, "")
	pc, err := c.ListenPacket(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	_ = pc.SetDeadline(time.Now().Add(5 * time.Second))
	to := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5353}
	if _, err := pc.WriteTo([]byte("ping"), to); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, from, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if string(buf[:n]) != "ping" {
		t.Fatalf("got %q", buf[:n])
	}
	if ua, ok := from.(*net.UDPAddr); !ok || ua.Port != 5353 || !ua.IP.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatalf("from %v", from)
	}
	if err := pc.Close(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if n := v.h.udp.Load(); n != 1 {
		t.Fatalf("server handled %d udp associations", n)
	}
}

func TestNUDPDisabled(t *testing.T) {
	v, _ := startVPS(t, false, false)
	c := newTestClient(t, v.addr, false, "")
	pc, err := c.ListenPacket(context.Background())
	if err != nil {
		return
	}
	defer pc.Close()
	_ = pc.SetDeadline(time.Now().Add(time.Second))
	if _, _, err := pc.ReadFrom(make([]byte, 16)); err == nil {
		t.Fatal("udp datagram accepted while udp is off")
	}
}

func TestWSEcho(t *testing.T) {
	v, pin := startVPS(t, true, true)
	c := newTestClientMode(t, v.addr, true, pin, "ws", "tls")
	echoRound(t, c, []byte("hello ws"))
}

func TestEncEcho(t *testing.T) {
	v, _ := startVPS(t, false, true)
	c := newTestClientMode(t, v.addr, false, "", "nudp", "enc")
	echoRound(t, c, []byte("hello enc"))
}

func TestWSMuxEcho(t *testing.T) {
	v, pin := startVPS(t, true, true)
	c := newTestClientMode(t, v.addr, true, pin, "ws", "tls")
	echoRound(t, c, []byte("hello ws mux"))
	pc, err := c.ListenPacket(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	_ = pc.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := pc.WriteTo([]byte("udp ws"), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5353}); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, _, err := pc.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "udp ws" {
		t.Fatalf("udp ws: %v %q", err, buf[:n])
	}
}

func TestEncMuxEcho(t *testing.T) {
	v, _ := startVPS(t, false, true)
	c := newTestClientMode(t, v.addr, false, "", "nudp", "enc")
	pc, err := c.ListenPacket(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	_ = pc.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := pc.WriteTo([]byte("udp enc"), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5353}); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, _, err := pc.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "udp enc" {
		t.Fatalf("udp enc: %v %q", err, buf[:n])
	}
}

func TestNonNakisRejected(t *testing.T) {
	v, _ := startVPS(t, false, true)
	conn, err := net.Dial("tcp", v.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte("PING / HTTP/1.1\r\nHost: x\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	var one [1]byte
	if _, err := conn.Read(one[:]); err == nil {
		t.Fatal("server answered a non nakis connection")
	} else if errors.Is(err, io.EOF) {
		return
	} else {
		t.Fatal(err)
	}
}

func TestBadPin(t *testing.T) {
	v, _ := startVPS(t, true, true)
	c := newTestClient(t, v.addr, true, "0000000000000000000000000000000000000000000000000000000000000000")
	if _, err := c.DialTCP(context.Background(), "echo.test", 80); err == nil {
		t.Fatal("handshake with a wrong pin succeeded")
	}
}

type refuseHandler struct{}

func (refuseHandler) HandleTCP(ctx context.Context, target string, conn net.Conn) {
	_ = conn.Close()
}

func (refuseHandler) HandleUDP(ctx context.Context, remote net.Addr, conn net.PacketConn) {
	_ = conn.Close()
}

func TestServerRefuses(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(ServerConfig{
		UUID:             testUUID,
		HandshakeTimeout: 3 * time.Second,
		IdleTimeout:      10 * time.Second,
		ShutdownTimeout:  time.Second,
		HalfCloseTimeout: 5 * time.Second,
		SendPack:         32 << 10,
		SendTail:         512,
		SendQuiet:        0,
		UDP:              true,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx, ln, refuseHandler{}) }()
	defer ln.Close()

	c := newTestClient(t, ln.Addr().String(), false, "")
	conn, err := c.DialTCP(context.Background(), "dead.test", 80)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	var one [1]byte
	if _, err := conn.Read(one[:]); err == nil {
		t.Fatal("refused session returned data")
	} else {
		var mew *MewError
		if !errors.As(err, &mew) || mew.Msg != "connect failed" {
			t.Fatalf("want connect failed, got %v", err)
		}
	}
}

