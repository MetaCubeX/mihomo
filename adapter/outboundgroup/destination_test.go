package outboundgroup

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/adapter/provider"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
)

type destinationTestProxy struct {
	C.Proxy
	name  string
	info  C.ProxyInfo
	calls atomic.Int64
	dial  func(context.Context, *C.Metadata) (C.Conn, error)
}

func (p *destinationTestProxy) Name() string                { return p.name }
func (p *destinationTestProxy) Addr() string                { return "" }
func (p *destinationTestProxy) Type() C.AdapterType         { return C.Http }
func (p *destinationTestProxy) ProxyInfo() C.ProxyInfo      { return p.info }
func (p *destinationTestProxy) AliveForTestUrl(string) bool { return true }

func (p *destinationTestProxy) DialContext(ctx context.Context, m *C.Metadata) (C.Conn, error) {
	p.calls.Add(1)
	return p.dial(ctx, m)
}

func destinationTestConn(proxy C.ProxyAdapter) C.Conn {
	conn, peer := net.Pipe()
	_ = peer.Close()
	return outbound.NewConn(conn, proxy)
}

func destinationTestGroup(t testing.TB, a, b C.Proxy, enabled bool) *Fallback {
	t.Helper()
	proxies := []C.Proxy{a, b}
	status, err := utils.NewUnsignedRanges[uint16]("*")
	if err != nil {
		t.Fatal(err)
	}
	hc := provider.NewHealthCheck(proxies, "", 0, 0, true, status)
	p, err := provider.NewCompatibleProvider("test", proxies, hc)
	if err != nil {
		t.Fatal(err)
	}
	f, err := NewFallback(GroupCommonOption{Name: "test"}, FallbackOption{DestinationAware: enabled}, a, []P.ProxyProvider{p})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return f
}

func TestDestinationPreference(t *testing.T) {
	var failA atomic.Bool
	firstAlternate := make(chan struct{})
	secondAlternate := make(chan struct{})
	a := &destinationTestProxy{name: "a"}
	b := &destinationTestProxy{name: "b"}
	a.dial = func(_ context.Context, m *C.Metadata) (C.Conn, error) {
		if m.Host == "second.example" {
			close(secondAlternate)
			return nil, errors.New("dial failed")
		}
		if failA.Load() {
			return nil, errors.New("dial failed")
		}
		if m.Host == "first.example" {
			<-firstAlternate
		}
		return destinationTestConn(a), nil
	}
	b.dial = func(_ context.Context, m *C.Metadata) (C.Conn, error) {
		if m.Host == "second.example" {
			<-secondAlternate
		}
		if !failA.Load() && m.Host != "second.example" {
			close(firstAlternate)
			return nil, errors.New("dial failed")
		}
		return destinationTestConn(b), nil
	}
	f := destinationTestGroup(t, a, b, true)
	metadata := &C.Metadata{Host: "first.example", DstPort: 443}
	dial := func(want string) {
		t.Helper()
		conn := f.DialDestination(context.Background(), metadata)
		if conn == nil {
			t.Fatal("no connection")
		}
		defer conn.Close()
		if got := conn.Chains().String(); got != "test["+want+"]" {
			t.Fatalf("chain = %s, want test[%s]", got, want)
		}
	}
	dial("a")
	metadata.Host = "second.example"
	dial("b")
	metadata.Host = "FIRST.EXAMPLE."
	before := b.calls.Load()
	dial("a")
	if b.calls.Load() != before {
		t.Fatal("warm lookup dialed the other candidate")
	}
	failA.Store(true)
	dial("b")
	before = a.calls.Load()
	dial("b")
	if a.calls.Load() != before {
		t.Fatal("failed preference was retained")
	}
	f.ForceSet("a")
	if conn := f.DialDestination(context.Background(), metadata); conn != nil {
		_ = conn.Close()
		t.Fatal("adaptive path bypassed a fixed choice")
	}
}

func TestDestinationRaceClosesLoser(t *testing.T) {
	a := &destinationTestProxy{name: "a"}
	b := &destinationTestProxy{name: "b"}
	started := make(chan struct{})
	peerReady := make(chan net.Conn, 1)
	a.dial = func(context.Context, *C.Metadata) (C.Conn, error) {
		<-started
		return destinationTestConn(a), nil
	}
	b.dial = func(ctx context.Context, _ *C.Metadata) (C.Conn, error) {
		close(started)
		<-ctx.Done()
		conn, peer := net.Pipe()
		peerReady <- peer
		return outbound.NewConn(conn, b), nil
	}
	f := destinationTestGroup(t, a, b, true)
	conn := f.DialDestination(context.Background(), &C.Metadata{Host: "example.test", DstPort: 80})
	if conn == nil {
		t.Fatal("no winner")
	}
	defer conn.Close()
	select {
	case peer := <-peerReady:
		defer peer.Close()
		_ = peer.SetReadDeadline(time.Now().Add(time.Second))
		_, err := peer.Read(make([]byte, 1))
		if err == nil || errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("loser remained open: %v", err)
		}
		if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
			t.Fatal("loser remained open")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("losing dial was not canceled")
	}
}

func TestDestinationConcurrentWarmDials(t *testing.T) {
	a := &destinationTestProxy{name: "a"}
	b := &destinationTestProxy{name: "b"}
	a.dial = func(context.Context, *C.Metadata) (C.Conn, error) {
		return destinationTestConn(a), nil
	}
	b.dial = func(context.Context, *C.Metadata) (C.Conn, error) {
		return nil, errors.New("unexpected alternate dial")
	}
	f := destinationTestGroup(t, a, b, true)
	m := &C.Metadata{Host: "example.test", DstPort: 443}
	f.destination.preferred.Set(destinationKey{host: m.Host, port: m.DstPort}, a.Name())
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn := f.DialDestination(context.Background(), m)
			if conn == nil {
				t.Error("warm dial did not return a connection")
				return
			}
			_ = conn.Close()
		}()
	}
	wg.Wait()
	if b.calls.Load() != 0 {
		t.Fatal("warm dials started alternate attempts")
	}
}

func BenchmarkDestinationFallback(b *testing.B) {
	for _, enabled := range []bool{false, true} {
		name := "standard"
		if enabled {
			name = "warm"
		}
		b.Run(name, func(b *testing.B) {
			a := &destinationTestProxy{name: "a"}
			other := &destinationTestProxy{name: "b"}
			a.dial = func(context.Context, *C.Metadata) (C.Conn, error) {
				return destinationTestConn(a), nil
			}
			f := destinationTestGroup(b, a, other, enabled)
			m := &C.Metadata{Host: "example.test", DstPort: 443}
			if enabled {
				f.destination.preferred.Set(destinationKey{host: m.Host, port: m.DstPort}, a.Name())
			}
			ctx := context.Background()
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if enabled {
					_ = f.DialDestination(ctx, m).Close()
				} else {
					conn, _ := f.DialContext(ctx, m)
					_ = conn.Close()
				}
			}
		})
	}
}
