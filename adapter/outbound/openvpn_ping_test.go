package outbound

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ovpn "github.com/metacubex/mihomo/transport/openvpn"
)

func TestOpenVPNPingRestartHonorsExactInterval(t *testing.T) {
	const interval = 120 * time.Millisecond

	start := time.Now()
	var lastRecv atomic.Int64
	lastRecv.Store(start.UnixNano())

	sinceReceive := func() time.Duration {
		return time.Since(time.Unix(0, lastRecv.Load()))
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	timedOut := make(chan time.Time, 1)
	go runOpenVPNPingRestartLoop(ctx, interval, sinceReceive, func(time.Duration) {
		timedOut <- time.Now()
	})

	// Receive one packet shortly after startup. A fixed interval ticker would
	// skip the first tick and wait almost 2*interval (~240ms) to fire.
	time.Sleep(25 * time.Millisecond)
	packetAt := time.Now()
	lastRecv.Store(packetAt.UnixNano())

	select {
	case firedAt := <-timedOut:
		afterLastPacket := firedAt.Sub(packetAt)
		if afterLastPacket < interval-10*time.Millisecond {
			t.Fatalf("ping-restart fired too early: %v < %v", afterLastPacket, interval)
		}
		// Must fire well before 2*interval (old ticker worst-case was ~215ms).
		maxAllowed := interval + 70*time.Millisecond
		if afterLastPacket > maxAllowed {
			t.Fatalf("ping-restart delayed like coarse ticker: %v > %v", afterLastPacket, maxAllowed)
		}
	case <-time.After(3 * interval):
		t.Fatal("ping-restart did not fire")
	}
}

func TestOpenVPNPingLoopHonorsExactIntervalAndDoesNotSpinOnDroppedSend(t *testing.T) {
	const interval = 90 * time.Millisecond

	start := time.Now()
	var lastSend atomic.Int64
	lastSend.Store(start.UnixNano())

	sinceSend := func() time.Duration {
		return time.Since(time.Unix(0, lastSend.Load()))
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sentCh := make(chan time.Time, 4)
	go runOpenVPNPingLoop(ctx, interval, sinceSend, func(context.Context, time.Duration) error {
		// Deliberately do NOT advance lastSend (simulating a dropped UDP ping
		// where client.WritePing returns nil without calling markSend).
		sentCh <- time.Now()
		return nil
	})

	// Record activity shortly after startup; first ping must fire ~interval after
	// activity, not ~2*interval.
	time.Sleep(20 * time.Millisecond)
	activityAt := time.Now()
	lastSend.Store(activityAt.UnixNano())

	var firstPing time.Time
	select {
	case firstPing = <-sentCh:
		afterActivity := firstPing.Sub(activityAt)
		if afterActivity < interval-10*time.Millisecond {
			t.Fatalf("first ping sent too early: %v < %v", afterActivity, interval)
		}
		maxAllowed := interval + 60*time.Millisecond
		if afterActivity > maxAllowed {
			t.Fatalf("first ping delayed like coarse ticker: %v > %v", afterActivity, maxAllowed)
		}
	case <-time.After(3 * interval):
		t.Fatal("first ping was not sent")
	}

	// Because lastSend was not updated, the next ping must still wait one full
	// interval rather than spinning immediately.
	select {
	case secondPing := <-sentCh:
		gap := secondPing.Sub(firstPing)
		if gap < interval-15*time.Millisecond {
			t.Fatalf("ping loop spun after dropped write: gap %v < %v", gap, interval)
		}
	case <-time.After(3 * interval):
		t.Fatal("second ping was not sent")
	}
}

func TestOpenVPNPingRestartDetectsSleepJumpWithinTimerCap(t *testing.T) {
	const (
		interval = time.Hour
		maxStep  = 20 * time.Millisecond
	)

	var elapsedNano atomic.Int64
	sinceReceive := func() time.Duration {
		return time.Duration(elapsedNano.Load())
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	timedOut := make(chan time.Duration, 1)
	go runOpenVPNPingRestartLoopWithCap(ctx, interval, maxStep, sinceReceive, func(d time.Duration) {
		timedOut <- d
	})

	// Simulate the host waking after sleeping past PingRestart while Go's
	// monotonic timer had armed a much longer interval.
	time.Sleep(15 * time.Millisecond)
	elapsedNano.Store(int64(2 * time.Hour))

	select {
	case got := <-timedOut:
		if got < interval {
			t.Fatalf("expected timeout elapsed >= %v, got %v", interval, got)
		}
	case <-time.After(250 * time.Millisecond):
		t.Fatal("ping-restart did not fire promptly after simulated sleep jump")
	}
}

func TestOpenVPNPingLoopSendsPromptlyAfterSleepJump(t *testing.T) {
	const (
		interval = time.Hour
		maxStep  = 20 * time.Millisecond
	)

	var elapsedNano atomic.Int64
	sinceSend := func() time.Duration {
		return time.Duration(elapsedNano.Load())
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sentCh := make(chan time.Duration, 2)
	go runOpenVPNPingLoopWithCap(ctx, interval, maxStep, sinceSend, func(_ context.Context, d time.Duration) error {
		sentCh <- d
		return nil
	})

	time.Sleep(15 * time.Millisecond)
	elapsedNano.Store(int64(2 * time.Hour))

	select {
	case got := <-sentCh:
		if got < interval {
			t.Fatalf("expected ping elapsed >= %v, got %v", interval, got)
		}
	case <-time.After(250 * time.Millisecond):
		t.Fatal("ping loop did not send promptly after simulated sleep jump")
	}
}

type pingTestPacketIO struct {
	localAddr net.Addr
	closed    chan struct{}
	closeOnce sync.Once
}

func (p *pingTestPacketIO) ReadPacket() ([]byte, error) {
	<-p.closed
	return nil, net.ErrClosed
}

func (p *pingTestPacketIO) WritePacket([]byte) error {
	select {
	case <-p.closed:
		return net.ErrClosed
	default:
		return nil
	}
}

func (p *pingTestPacketIO) Close() error {
	p.closeOnce.Do(func() { close(p.closed) })
	return nil
}

func (p *pingTestPacketIO) LocalAddr() net.Addr  { return p.localAddr }
func (p *pingTestPacketIO) RemoteAddr() net.Addr { return &net.UDPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 1194} }

type pingTestIPStack struct {
	closed    chan struct{}
	closeOnce sync.Once
}

func (*pingTestIPStack) Start() error { return nil }
func (*pingTestIPStack) DialTCP(context.Context, string, netip.AddrPort, netip.AddrPort) (net.Conn, error) {
	return nil, net.ErrClosed
}
func (*pingTestIPStack) DialUDP(context.Context, string, netip.AddrPort, netip.AddrPort) (net.Conn, error) {
	return nil, net.ErrClosed
}
func (*pingTestIPStack) DialIP(context.Context, string, netip.Addr, netip.Addr) (net.Conn, error) {
	return nil, net.ErrClosed
}
func (*pingTestIPStack) ListenTCP(context.Context, string, netip.AddrPort) (net.Listener, error) {
	return nil, net.ErrClosed
}
func (*pingTestIPStack) ListenUDP(context.Context, string, netip.AddrPort) (net.PacketConn, error) {
	return nil, net.ErrClosed
}
func (*pingTestIPStack) ListenIP(context.Context, string, netip.Addr) (net.PacketConn, error) {
	return nil, net.ErrClosed
}
func (s *pingTestIPStack) Read([][]byte, []int, int) (int, error) {
	<-s.closed
	return 0, net.ErrClosed
}
func (s *pingTestIPStack) Write([][]byte, int) (int, error) {
	select {
	case <-s.closed:
		return 0, net.ErrClosed
	default:
		return 1, nil
	}
}
func (*pingTestIPStack) MTU() (int, error)    { return 1400, nil }
func (*pingTestIPStack) Name() (string, error) { return "ping-test", nil }
func (*pingTestIPStack) BatchSize() int        { return 1 }
func (s *pingTestIPStack) Close() error {
	s.closeOnce.Do(func() { close(s.closed) })
	return nil
}

func generatePingTestCAPEM(t *testing.T) string {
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

func TestOpenVPNRunResetsStaleSessionImmediately(t *testing.T) {
	o, err := NewOpenVPN(OpenVPNOption{
		Name:     "test-ovpn-stale",
		Server:   "127.0.0.1",
		Port:     1,
		Proto:    "tcp",
		CA:       generatePingTestCAPEM(t),
		Username: "u",
		Password: "p",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()

	pktIO := &pingTestPacketIO{
		localAddr: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 54321},
		closed:    make(chan struct{}),
	}
	client, err := ovpn.NewClient(o.config, pktIO)
	if err != nil {
		t.Fatal(err)
	}
	stack := &pingTestIPStack{closed: make(chan struct{})}

	o.client = client
	o.tunDevice = stack
	o.running = true
	// Start packet loops with PingRestart=0 so no background watchdog fires
	// (simulating a frozen OS sleep timer right after wake) while still racing
	// the read/write loop defer stop() against resetRunningLocked() under -race.
	o.startPacketLoops()

	time.Sleep(40 * time.Millisecond)

	// Enable PingRestart now so run() must detect staleness on the dial fast path.
	o.config.PingRestart = 25 * time.Millisecond
	select {
	case <-pktIO.closed:
		t.Fatal("packetIO closed prematurely before run()")
	default:
	}

	dialCtx, dialCancel := context.WithTimeout(context.Background(), time.Second)
	defer dialCancel()
	if _, _, err := o.run(dialCtx); err == nil {
		t.Fatal("expected run() to reject stale session and attempt reconnect")
	}

	select {
	case <-pktIO.closed:
	case <-time.After(time.Second):
		t.Fatal("stale OpenVPN packetIO was not closed on dial")
	}
	select {
	case <-stack.closed:
	case <-time.After(time.Second):
		t.Fatal("stale OpenVPN ipStack was not closed on dial")
	}
	if o.running {
		t.Fatal("expected o.running to be false after stale session reset")
	}
}
