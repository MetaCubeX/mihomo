package nakis

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/ech"
	"github.com/metacubex/mihomo/transport/nakis/internal/secure"
)

// These tests exercise the real reference CLI (github.com/n-yarvex/nakis) as a
// black box in both directions. They are opt-in because they need a reference
// binary; run with:
//
//	NAKIS_REF_BIN=/path/to/nakis go test ./transport/nakis -run ReferenceInterop -v
//
// For mihomo-client -> reference-server tests, NAKIS_REF_TARGET must name a
// reachable non-private address of this host (the reference server rejects
// loopback and private targets on purpose).
func TestReferenceInterop(t *testing.T) {
	bin := os.Getenv("NAKIS_REF_BIN")
	if bin == "" {
		t.Skip("set NAKIS_REF_BIN to run reference interoperability tests")
	}
	if _, err := os.Stat(bin); err != nil {
		t.Skipf("reference binary unavailable: %v", err)
	}
	for _, security := range []string{"tls", "tls+ech", "enc"} {
		t.Run("ref-client-to-mihomo-server/"+security, func(t *testing.T) {
			interopRefClientToMihomo(t, bin, security)
		})
	}
	target := os.Getenv("NAKIS_REF_TARGET")
	if target == "" {
		t.Log("NAKIS_REF_TARGET not set; skipping mihomo-client -> reference-server")
		return
	}
	for _, security := range []string{"tls", "tls+ech", "enc"} {
		t.Run("mihomo-client-to-ref-server/"+security, func(t *testing.T) {
			interopMihomoToRef(t, bin, security, target)
		})
	}
}

func freeTCPAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func waitTCP(t *testing.T, addr string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", addr)
}

type cmdBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (c *cmdBuffer) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.b.Write(p)
}

func (c *cmdBuffer) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.b.String()
}

func startRef(t *testing.T, bin string, args ...string) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	buf := &cmdBuffer{}
	cmd.Stdout = buf
	cmd.Stderr = buf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start reference: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
		if t.Failed() {
			t.Logf("reference output:\n%s", buf.String())
		}
	})
}

func writeJSON(t *testing.T, name string, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeTestCert(t *testing.T) (certPath, keyPath, pin string) {
	t.Helper()
	certPEM, keyPEM, pin, err := secure.HatchCert("localhost", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath = filepath.Join(dir, "cert.pem")
	keyPath = filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath, pin
}

func interopRefClientToMihomo(t *testing.T, bin, mode string) {
	key, _ := mustKey(t)
	certPath, keyPath, pin := writeTestCert(t)
	useECH := mode == "tls+ech"
	security := mode
	if useECH {
		security = "tls"
	}
	srvCfg := ServerConfig{Key: key, Security: security}
	var echConfigB64 string
	if security == "tls" {
		certPEM, err := os.ReadFile(certPath)
		if err != nil {
			t.Fatal(err)
		}
		keyPEM, err := os.ReadFile(keyPath)
		if err != nil {
			t.Fatal(err)
		}
		opts := TLSServerOptions{
			Certificate: string(certPEM),
			PrivateKey:  string(keyPEM),
		}
		if useECH {
			var echKeyPEM string
			echConfigB64, echKeyPEM, err = ech.GenECHConfig("cover.example")
			if err != nil {
				t.Fatal(err)
			}
			opts.ECHKey = echKeyPEM
		}
		tlsCfg, err := BuildServerTLS(opts)
		if err != nil {
			t.Fatal(err)
		}
		srvCfg.TLSConfig = tlsCfg
	}
	tcpEcho, stopTCP := startTCPEcho(t)
	defer stopTCP()
	_ = tcpEcho
	serverAddr := startTestServer(t, srvCfg, &testHandler{})
	socksAddr := freeTCPAddr(t)
	cfg := map[string]any{
		"listen":    socksAddr,
		"server":    serverAddr,
		"key":       key,
		"security":  security,
		"log_level": "error",
	}
	if security == "tls" {
		cfg["sni"] = "localhost"
		cfg["tls_pins"] = []string{pin}
		if useECH {
			cfg["ech_config"] = echConfigB64
		}
	}
	cfgPath := writeJSON(t, "client.json", cfg)
	startRef(t, bin, "client", "-c", cfgPath)
	waitTCP(t, socksAddr, 8*time.Second)

	host, portStr, _ := net.SplitHostPort(tcpEcho)
	_ = host
	// Use a domain name to exercise name encoding through the reference
	// client and mihomo's flow bridge; the test handler resolves it locally.
	target := net.JoinHostPort("localhost", portStr)
	conn := socks5Connect(t, socksAddr, target)
	echoRoundTrip(t, conn, 128<<10)
	_ = conn.Close()

	// UDP ASSOCIATE through the reference SOCKS5 client to the mihomo server's
	// Puff bridge, echoed back by testHandler.
	ctl := socks5UDPAssociate(t, socksAddr)
	defer ctl.Close()
	relay, err := net.Dial("udp", ctl.relay)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	_, echoPort, _ := net.SplitHostPort(tcpEcho)
	_ = echoPort
	udpTarget := net.JoinHostPort("127.0.0.1", "5353")
	payload := []byte("nakis-ref-client-udp")
	packet := append(socksUDPHeader(t, udpTarget), payload...)
	if _, err := relay.Write(packet); err != nil {
		t.Fatal(err)
	}
	_ = relay.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 4096)
	n, err := relay.Read(buf)
	if err != nil {
		t.Fatalf("read SOCKS UDP reply: %v", err)
	}
	_, _, data, err := parseSOCKS5UDP(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, payload) {
		t.Fatalf("UDP reply = %q, want %q", data, payload)
	}
}

func interopMihomoToRef(t *testing.T, bin, mode, targetHost string) {
	key, _ := mustKey(t)
	certPath, keyPath, pin := writeTestCert(t)
	useECH := mode == "tls+ech"
	security := mode
	if useECH {
		security = "tls"
	}
	echoAddr, stopTCP := startTCPEchoOn(t, "0.0.0.0:0")
	defer stopTCP()
	_, echoPort, _ := net.SplitHostPort(echoAddr)
	udpAddr := startUDPEcho(t, "0.0.0.0:0")

	serverAddr := freeTCPAddr(t)
	cfg := map[string]any{
		"listen":    serverAddr,
		"key":       key,
		"security":  security,
		"log_level": "error",
	}
	var clientECH []byte
	if security == "tls" {
		cfg["tls_cert"] = certPath
		cfg["tls_key"] = keyPath
		if useECH {
			kit, err := secure.HatchECH("cover.example", 1)
			if err != nil {
				t.Fatal(err)
			}
			cfg["ech_keys"] = []map[string]any{{
				"config": kit.Config,
				"key":    kit.PrivateKey,
				"retry":  true,
			}}
			clientECH, err = base64.StdEncoding.DecodeString(kit.ConfigList)
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	cfgPath := writeJSON(t, "server.json", cfg)
	startRef(t, bin, "server", "-c", cfgPath)
	waitTCP(t, serverAddr, 8*time.Second)

	clientCfg := ClientConfig{
		Server:    []string{serverAddr},
		Key:       key,
		Security:  security,
		ECHConfig: clientECH,
	}
	if security == "tls" {
		clientCfg.SNI = "localhost"
		clientCfg.Pins = []string{pin}
	}
	cli, err := NewClient(clientCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	conn, err := cli.DialTCP(ctx, targetHost, mustPort(t, echoPort))
	if err != nil {
		t.Fatalf("DialTCP: %v", err)
	}
	echoRoundTrip(t, conn, 128<<10)
	_ = conn.Close()

	pc, err := cli.ListenPacket(ctx)
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer pc.Close()
	udpTarget := &net.UDPAddr{IP: net.ParseIP(targetHost), Port: int(udpAddr)}
	payload := []byte("nakis-mihomo-client-udp")
	if _, err := pc.WriteTo(payload, udpTarget); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 4096)
	n, from, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom: %v", err)
	}
	if !bytes.Equal(buf[:n], payload) {
		t.Fatalf("UDP reply = %q, want %q", buf[:n], payload)
	}
	host, port, err := hostPortOf(from)
	if err != nil || host != targetHost || int(port) != udpTarget.Port {
		t.Fatalf("from = %v (%q:%d), want %s:%d", from, host, port, targetHost, udpTarget.Port)
	}
}

func mustPort(t *testing.T, s string) uint16 {
	t.Helper()
	var p int
	if _, err := fmt.Sscan(s, &p); err != nil || p <= 0 || p > 65535 {
		t.Fatalf("bad port %q: %v", s, err)
	}
	return uint16(p)
}

func startTCPEchoOn(t *testing.T, addr string) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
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

func startUDPEcho(t *testing.T, addr string) uint16 {
	t.Helper()
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteToUDP(buf[:n], from)
		}
	}()
	return uint16(pc.LocalAddr().(*net.UDPAddr).Port)
}

func readSOCKS5Reply(conn net.Conn) (string, error) {
	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		return "", err
	}
	if head[0] != 5 || head[1] != 0 {
		return "", fmt.Errorf("SOCKS5 reply status %d/%d", head[0], head[1])
	}
	var host string
	switch head[3] {
	case 1:
		ip := make([]byte, 4)
		if _, err := io.ReadFull(conn, ip); err != nil {
			return "", err
		}
		host = net.IP(ip).String()
	case 3:
		var n [1]byte
		if _, err := io.ReadFull(conn, n[:]); err != nil {
			return "", err
		}
		name := make([]byte, n[0])
		if _, err := io.ReadFull(conn, name); err != nil {
			return "", err
		}
		host = string(name)
	case 4:
		ip := make([]byte, 16)
		if _, err := io.ReadFull(conn, ip); err != nil {
			return "", err
		}
		host = net.IP(ip).String()
	default:
		return "", fmt.Errorf("bad SOCKS5 atyp %d", head[3])
	}
	var port [2]byte
	if _, err := io.ReadFull(conn, port[:]); err != nil {
		return "", err
	}
	return net.JoinHostPort(host, fmt.Sprint(binary.BigEndian.Uint16(port[:]))), nil
}

func socks5Connect(t *testing.T, socksAddr, target string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", socksAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil || resp[0] != 5 || resp[1] != 0 {
		t.Fatalf("SOCKS5 auth: %v %v", resp, err)
	}
	req, err := socksAddrBytes(target)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(append([]byte{5, 1, 0}, req...)); err != nil {
		t.Fatal(err)
	}
	if _, err := readSOCKS5Reply(conn); err != nil {
		t.Fatal(err)
	}
	return conn
}

type udpAssociate struct {
	net.Conn
	relay string
}

func socks5UDPAssociate(t *testing.T, socksAddr string) *udpAssociate {
	t.Helper()
	conn, err := net.DialTimeout("tcp", socksAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil || resp[0] != 5 || resp[1] != 0 {
		t.Fatalf("SOCKS5 auth: %v %v", resp, err)
	}
	if _, err := conn.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	relay, err := readSOCKS5Reply(conn)
	if err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	host, port, err := net.SplitHostPort(relay)
	if err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	if ip := net.ParseIP(host); ip == nil || ip.IsUnspecified() {
		host = "127.0.0.1"
	}
	return &udpAssociate{Conn: conn, relay: net.JoinHostPort(host, port)}
}

func socksAddrBytes(target string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	var port uint64
	_, err = fmt.Sscan(portStr, &port)
	if err != nil || port == 0 || port > 65535 {
		return nil, fmt.Errorf("bad port %q", portStr)
	}
	b := []byte{0, 0}
	binary.BigEndian.PutUint16(b, uint16(port))
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return append([]byte{1}, append(v4, b...)...), nil
		}
		return append([]byte{4}, append(ip.To16(), b...)...), nil
	}
	if len(host) > 255 {
		return nil, errors.New("host too long")
	}
	out := []byte{3, byte(len(host))}
	out = append(out, host...)
	return append(out, b...), nil
}

func socksUDPHeader(t *testing.T, target string) []byte {
	t.Helper()
	addr, err := socksAddrBytes(target)
	if err != nil {
		t.Fatal(err)
	}
	return append([]byte{0, 0, 0}, addr...)
}

func parseSOCKS5UDP(packet []byte) (string, uint16, []byte, error) {
	if len(packet) < 4 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
		return "", 0, nil, errors.New("bad SOCKS5 UDP header")
	}
	off := 4
	var host string
	switch packet[3] {
	case 1:
		if len(packet) < off+4+2 {
			return "", 0, nil, errors.New("short IPv4 UDP header")
		}
		host = net.IP(packet[off : off+4]).String()
		off += 4
	case 3:
		if len(packet) < off+1 {
			return "", 0, nil, errors.New("short domain UDP header")
		}
		n := int(packet[off])
		off++
		if len(packet) < off+n+2 {
			return "", 0, nil, errors.New("short domain UDP header")
		}
		host = string(packet[off : off+n])
		off += n
	case 4:
		if len(packet) < off+16+2 {
			return "", 0, nil, errors.New("short IPv6 UDP header")
		}
		host = net.IP(packet[off : off+16]).String()
		off += 16
	default:
		return "", 0, nil, fmt.Errorf("bad UDP atyp %d", packet[3])
	}
	port := binary.BigEndian.Uint16(packet[off : off+2])
	off += 2
	return strings.TrimSpace(host), port, packet[off:], nil
}
