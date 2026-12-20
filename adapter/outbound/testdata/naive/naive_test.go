//go:build !no_naive && with_naive && with_naive_bridge && ((linux && !android && (((amd64 || arm64 || 386 || arm || riscv64 || loong64) && (cgo || with_purego)) || ((mipsle || (mips64le && !with_musl)) && cgo && !with_purego))) || (darwin && !ios && (amd64 || arm64) && (cgo || with_purego)) || (windows && with_purego && (amd64 || arm64)))

package outbound

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	SM "github.com/sagernet/sing/common/metadata"
)

type naiveHandshakeEngine struct {
	naiveFakeEngine
	result    chan error
	closed    chan struct{}
	ready     chan struct{}
	closeOnce sync.Once
}

type naiveHandshakeConn struct {
	net.Conn
	engine *naiveHandshakeEngine
}

func (c *naiveHandshakeConn) HandshakeContext(ctx context.Context) error {
	close(c.engine.ready)
	select {
	case err := <-c.engine.result:
		return err
	case <-ctx.Done():
		return ctx.Err()
	case <-c.engine.closed:
		return net.ErrClosed
	}
}

func (e *naiveHandshakeEngine) Dial(context.Context, SM.Socksaddr) (net.Conn, error) {
	a, b := net.Pipe()
	_ = b.Close()
	return &naiveHandshakeConn{Conn: a, engine: e}, nil
}

func (e *naiveHandshakeEngine) Close() error {
	e.closeOnce.Do(func() { close(e.closed) })
	return nil
}

func TestNaiveHandshakeErrorsAndCancellation(t *testing.T) {
	for _, mode := range []string{"auth", "cancel", "close"} {
		t.Run(mode, func(t *testing.T) {
			engine := &naiveHandshakeEngine{result: make(chan error, 1), closed: make(chan struct{}), ready: make(chan struct{})}
			n := &Naive{newClient: func() (naiveEngine, error) { return engine, nil }, idleTimeout: time.Second, cancel: func() {}}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			result := make(chan error, 1)
			go func() { _, err := n.dial(ctx, SM.ParseSocksaddr("example.com:443")); result <- err }()
			select {
			case <-engine.ready:
			case <-time.After(time.Second):
				t.Fatal("handshake did not start")
			}
			sentinel := errors.New("HTTP 407 authentication failed")
			switch mode {
			case "auth":
				engine.result <- sentinel
			case "cancel":
				cancel()
			case "close":
				finished := make(chan struct{})
				go func() { _ = n.Close(); close(finished) }()
				select {
				case <-finished:
				case <-time.After(time.Second):
					t.Fatal("Close blocked on handshake")
				}
			}
			select {
			case err := <-result:
				if err == nil {
					t.Fatal("expected handshake error")
				}
				if mode == "auth" && !errors.Is(err, sentinel) {
					t.Fatalf("authentication error lost: %v", err)
				}
				if mode == "cancel" && !errors.Is(err, context.Canceled) {
					t.Fatalf("cancellation lost: %v", err)
				}
			case <-time.After(time.Second):
				t.Fatal("handshake did not return")
			}
			_ = n.Close()
			n.mu.Lock()
			defer n.mu.Unlock()
			if n.active != 0 {
				t.Fatalf("handshake leaked %d leases", n.active)
			}
		})
	}
}

type naiveRecordingDialer struct{ address string }

func (d *naiveRecordingDialer) DialContext(_ context.Context, _, address string) (net.Conn, error) {
	d.address = address
	return nil, nil
}

type naiveFakeEngine struct {
	starts atomic.Int32
	closes atomic.Int32
}

func (e *naiveFakeEngine) Start() error { e.starts.Add(1); return nil }
func (e *naiveFakeEngine) Close() error { e.closes.Add(1); return nil }
func (e *naiveFakeEngine) Dial(context.Context, SM.Socksaddr) (net.Conn, error) {
	a, b := net.Pipe()
	_ = b.Close()
	return a, nil
}

func TestNaiveEngineIdleLifecycle(t *testing.T) {
	var created atomic.Int32
	newEngine := func() (naiveEngine, error) { created.Add(1); return new(naiveFakeEngine), nil }
	n := &Naive{newClient: newEngine, idleTimeout: 40 * time.Millisecond, cancel: func() {}}
	dst := SM.ParseSocksaddr("example.com:443")
	c1, err := n.dial(context.Background(), dst)
	if err != nil {
		t.Fatal(err)
	}
	first := n.client.(*naiveFakeEngine)
	c2, err := n.dial(context.Background(), dst)
	if err != nil {
		t.Fatal(err)
	}
	_ = c1.Close()
	_ = c1.Close()
	time.Sleep(80 * time.Millisecond)
	if got := first.closes.Load(); got != 0 {
		t.Fatalf("active connection shut down: %d", got)
	}
	_ = c2.Close()
	deadline := time.Now().Add(time.Second)
	for first.closes.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := first.closes.Load(); got != 1 {
		t.Fatalf("idle engine close count = %d", got)
	}
	c3, err := n.dial(context.Background(), dst)
	if err != nil {
		t.Fatal(err)
	}
	if got := created.Load(); got != 2 {
		t.Fatalf("engine creation count = %d", got)
	}
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	_ = c3.Close()
	if _, err := n.dial(context.Background(), dst); err == nil {
		t.Fatal("dial after close succeeded")
	}
}

func TestNaiveConcurrentDialAndClose(t *testing.T) {
	newEngine := func() (naiveEngine, error) { return new(naiveFakeEngine), nil }
	n := &Naive{newClient: newEngine, idleTimeout: time.Millisecond, cancel: func() {}}
	dst := SM.ParseSocksaddr("example.com:443")
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := n.dial(context.Background(), dst)
			if err == nil {
				_ = c.Close()
			}
		}()
	}
	go func() { _ = n.Close() }()
	wg.Wait()
	_ = n.Close()
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.active != 0 {
		t.Fatalf("active leases = %d", n.active)
	}
}
func (d *naiveRecordingDialer) ListenPacket(context.Context, string, string, netip.AddrPort) (net.PacketConn, error) {
	return nil, nil
}

func TestNaiveDialerRestrictsAndMapsDestinations(t *testing.T) {
	inner := new(naiveRecordingDialer)
	d := &naiveDialer{inner: inner, server: SM.ParseSocksaddr("proxy.example:443")}
	if _, err := d.DialContext(context.Background(), "tcp", SM.ParseSocksaddr("proxy.example:443")); err != nil {
		t.Fatal(err)
	}
	if inner.address != "proxy.example:443" {
		t.Fatal(inner.address)
	}
	if _, err := d.DialContext(context.Background(), "udp", SM.ParseSocksaddr("[2001:4860:4860::8888]:443")); err == nil {
		t.Fatal("external probe not rejected")
	}
	if _, err := d.DialContext(context.Background(), "tcp", SM.ParseSocksaddr("proxy.example:444")); err == nil {
		t.Fatal("unexpected port accepted")
	}
	if _, err := d.DialContext(context.Background(), "udp", SM.ParseSocksaddr("[::1]:443")); err == nil {
		t.Fatal("unexpected loopback accepted")
	}
	d.localhostSNI = true
	if _, err := d.DialContext(context.Background(), "udp", SM.ParseSocksaddr("[::1]:443")); err != nil {
		t.Fatal(err)
	}
	if inner.address != "proxy.example:443" {
		t.Fatal(inner.address)
	}
}

func TestNaiveRejectsInsecureVerification(t *testing.T) {
	if _, err := NewNaive(NaiveOption{Server: "example.com", Port: 443, SkipCertVerify: true}); err == nil {
		t.Fatal("skip-cert-verify must not be ignored")
	}
}

func TestNaiveServerNameFallback(t *testing.T) {
	if got := naiveServerName(NaiveOption{Server: "localhost"}); got != "localhost" {
		t.Fatalf("expected server fallback, got %q", got)
	}
	if got := naiveServerName(NaiveOption{Server: "127.0.0.1", SNI: "example.com"}); got != "example.com" {
		t.Fatalf("expected SNI override, got %q", got)
	}
}
