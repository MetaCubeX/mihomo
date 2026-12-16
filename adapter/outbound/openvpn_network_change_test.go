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

	"github.com/metacubex/mihomo/component/iface"
	ovpn "github.com/metacubex/mihomo/transport/openvpn"
)

type stubOpenVPNPacketIO struct {
	localAddr net.Addr
	closed    chan struct{}
	closeOnce sync.Once
}

func newStubOpenVPNPacketIO(localAddr net.Addr) *stubOpenVPNPacketIO {
	return &stubOpenVPNPacketIO{
		localAddr: localAddr,
		closed:    make(chan struct{}),
	}
}

func (p *stubOpenVPNPacketIO) ReadPacket() ([]byte, error) {
	<-p.closed
	return nil, net.ErrClosed
}

func (p *stubOpenVPNPacketIO) WritePacket([]byte) error {
	select {
	case <-p.closed:
		return net.ErrClosed
	default:
		return nil
	}
}

func (p *stubOpenVPNPacketIO) Close() error {
	p.closeOnce.Do(func() { close(p.closed) })
	return nil
}

func (p *stubOpenVPNPacketIO) LocalAddr() net.Addr  { return p.localAddr }
func (p *stubOpenVPNPacketIO) RemoteAddr() net.Addr { return &net.UDPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 1194} }

type stubIPStack struct {
	closed    chan struct{}
	closeOnce sync.Once
}

func newStubIPStack() *stubIPStack {
	return &stubIPStack{closed: make(chan struct{})}
}

func (*stubIPStack) Start() error { return nil }
func (*stubIPStack) DialTCP(context.Context, string, netip.AddrPort, netip.AddrPort) (net.Conn, error) {
	return nil, net.ErrClosed
}
func (*stubIPStack) DialUDP(context.Context, string, netip.AddrPort, netip.AddrPort) (net.Conn, error) {
	return nil, net.ErrClosed
}
func (*stubIPStack) DialIP(context.Context, string, netip.Addr, netip.Addr) (net.Conn, error) {
	return nil, net.ErrClosed
}
func (*stubIPStack) ListenTCP(context.Context, string, netip.AddrPort) (net.Listener, error) {
	return nil, net.ErrClosed
}
func (*stubIPStack) ListenUDP(context.Context, string, netip.AddrPort) (net.PacketConn, error) {
	return nil, net.ErrClosed
}
func (*stubIPStack) ListenIP(context.Context, string, netip.Addr) (net.PacketConn, error) {
	return nil, net.ErrClosed
}
func (s *stubIPStack) Read([][]byte, []int, int) (int, error) {
	<-s.closed
	return 0, net.ErrClosed
}
func (s *stubIPStack) Write([][]byte, int) (int, error) {
	select {
	case <-s.closed:
		return 0, net.ErrClosed
	default:
		return 1, nil
	}
}
func (*stubIPStack) MTU() (int, error)    { return 1400, nil }
func (*stubIPStack) Name() (string, error) { return "stub", nil }
func (*stubIPStack) BatchSize() int        { return 1 }
func (s *stubIPStack) Close() error {
	s.closeOnce.Do(func() { close(s.closed) })
	return nil
}

func generateTestCAPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ovpn-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestOpenVPNNetworkChangeResetsActiveSession(t *testing.T) {
	o, err := NewOpenVPN(OpenVPNOption{
		Name:     "test-ovpn",
		Server:   "198.51.100.1",
		Port:     1194,
		Proto:    "udp",
		CA:       generateTestCAPEM(t),
		Username: "u",
		Password: "p",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()

	pktIO := newStubOpenVPNPacketIO(&net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 54321})
	client, err := ovpn.NewClient(o.config, pktIO)
	if err != nil {
		t.Fatal(err)
	}
	stack := newStubIPStack()

	sessionCtx, sessionCancel := context.WithCancel(o.runCtx)
	session := &openVPNSession{
		cancel:  sessionCancel,
		localIP: netip.MustParseAddr("192.0.2.10"),
	}
	var callbackCount atomic.Int32
	session.netChangeCloser = iface.RegisterNetworkChangeCallback(func() {
		callbackCount.Add(1)
		o.handleNetworkChange(session)
	})

	_ = o.runLock.Acquire(context.Background(), 1)
	o.sessionMu.Lock()
	o.session = session
	o.sessionMu.Unlock()
	o.client = client
	o.tunDevice = stack
	o.running = true
	o.startPacketLoops(sessionCtx, session, nil)
	o.runLock.Release(1)

	iface.NotifyNetworkChange()

	select {
	case <-pktIO.closed:
	case <-time.After(time.Second):
		t.Fatal("network change did not close OpenVPN transport")
	}
	select {
	case <-stack.closed:
	case <-time.After(time.Second):
		t.Fatal("network change did not close OpenVPN IP stack")
	}

	// Wait until stop() clears running state.
	deadline := time.Now().Add(time.Second)
	for {
		_ = o.runLock.Acquire(context.Background(), 1)
		running := o.running
		o.runLock.Release(1)
		if !running {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("OpenVPN remained marked running after network change reset")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Outbound itself must remain open so subsequent dials immediately reconnect.
	if err := o.runCtx.Err(); err != nil {
		t.Fatalf("network change permanently canceled outbound runCtx: %v", err)
	}

	// Callback must have been unregistered when the session stopped.
	before := callbackCount.Load()
	iface.NotifyNetworkChange()
	time.Sleep(50 * time.Millisecond)
	if after := callbackCount.Load(); after != before {
		t.Fatalf("stale network change callback fired after session teardown: %d -> %d", before, after)
	}
}

func TestOpenVPNNetworkChangeAbortsInFlightHandshake(t *testing.T) {
	// Listen on a local UDP socket that never replies so Handshake blocks.
	udpServer, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpServer.Close()
	serverAddr := udpServer.LocalAddr().(*net.UDPAddr)

	o, err := NewOpenVPN(OpenVPNOption{
		Name:             "test-ovpn-handshake",
		Server:           "127.0.0.1",
		Port:             serverAddr.Port,
		Proto:            "udp",
		CA:               generateTestCAPEM(t),
		Username:         "u",
		Password:         "p",
		HandshakeTimeout: 30,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()

	runErrCh := make(chan error, 1)
	go func() {
		_, _, err := o.run(context.Background())
		runErrCh <- err
	}()

	// Wait until startLocked has registered the in-flight session.
	deadline := time.Now().Add(time.Second)
	for {
		o.sessionMu.Lock()
		hasSession := o.session != nil
		o.sessionMu.Unlock()
		if hasSession {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("in-flight OpenVPN handshake did not register session")
		}
		time.Sleep(5 * time.Millisecond)
	}

	start := time.Now()
	iface.NotifyNetworkChange()

	select {
	case err := <-runErrCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("aborted handshake error = %v, want context.Canceled", err)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("aborted handshake took too long: %v", elapsed)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("network change did not abort in-flight OpenVPN handshake")
	}

	// Verify runLock was released and runCtx is still alive for reconnection.
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := o.runLock.Acquire(ctx, 1); err != nil {
		t.Fatalf("runLock not released after aborted handshake: %v", err)
	}
	o.runLock.Release(1)
	if err := o.runCtx.Err(); err != nil {
		t.Fatalf("outbound runCtx canceled on network change: %v", err)
	}
}

func TestOpenVPNShouldResetOnNetworkChangePinnedInterface(t *testing.T) {
	ca := generateTestCAPEM(t)

	// Unpinned outbound always resets on network change.
	unpinned, err := NewOpenVPN(OpenVPNOption{
		Name:     "unpinned",
		Server:   "198.51.100.1",
		Port:     1194,
		CA:       ca,
		Username: "u",
		Password: "p",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer unpinned.Close()
	if !unpinned.shouldResetOnNetworkChange(netip.MustParseAddr("192.0.2.1")) {
		t.Fatal("unpinned outbound should reset on network change")
	}

	// Find an active local interface with a concrete IP (e.g. loopback).
	iface.FlushCache()
	ifaces, err := iface.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	var pinnedName string
	var pinnedIP netip.Addr
	for name, ifObj := range ifaces {
		if ifObj.Flags&net.FlagUp == 0 {
			continue
		}
		for _, prefix := range ifObj.Addresses {
			addr := prefix.Addr().Unmap()
			if addr.IsValid() && !addr.IsUnspecified() {
				pinnedName = name
				pinnedIP = addr
				break
			}
		}
		if pinnedName != "" {
			break
		}
	}
	if pinnedName == "" {
		t.Skip("no active interface with address found")
	}

	pinned, err := NewOpenVPN(OpenVPNOption{
		BasicOption: BasicOption{Interface: pinnedName},
		Name:        "pinned",
		Server:      "198.51.100.1",
		Port:        1194,
		CA:          ca,
		Username:    "u",
		Password:    "p",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer pinned.Close()

	if pinned.shouldResetOnNetworkChange(pinnedIP) {
		t.Fatalf("pinned interface %s still has local IP %s; should not reset", pinnedName, pinnedIP)
	}
	if !pinned.shouldResetOnNetworkChange(netip.MustParseAddr("198.51.100.99")) {
		t.Fatalf("pinned interface %s lost local IP; should reset", pinnedName)
	}

	missing, err := NewOpenVPN(OpenVPNOption{
		BasicOption: BasicOption{Interface: "nonexistent-iface-999"},
		Name:        "missing",
		Server:      "198.51.100.1",
		Port:        1194,
		CA:          ca,
		Username:    "u",
		Password:    "p",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer missing.Close()
	if !missing.shouldResetOnNetworkChange(pinnedIP) {
		t.Fatal("missing pinned interface should trigger reset")
	}
}
