package provider

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
)

type testCountingProxy struct {
	C.Proxy
	calls atomic.Int32
	hit   chan struct{}
}

func (p *testCountingProxy) Name() string                      { return "test-proxy" }
func (p *testCountingProxy) AliveForTestUrl(string) bool       { return true }
func (p *testCountingProxy) LastDelayForTestUrl(string) uint16 { return 1 }
func (p *testCountingProxy) URLTest(context.Context, string, utils.IntRanges[uint16]) (uint16, error) {
	if p.calls.Add(1) == 1 && p.hit != nil {
		close(p.hit)
	}
	return 1, nil
}

func TestHealthCheckLazySkipsStartupAndProbesOnTouch(t *testing.T) {
	proxy := &testCountingProxy{hit: make(chan struct{})}
	hc := NewHealthCheck([]C.Proxy{proxy}, "http://example.com/generate_204", 1000, 300, true, nil)
	cp, err := NewCompatibleProvider("lazy-test", []C.Proxy{proxy}, hc)
	if err != nil {
		t.Fatal(err)
	}
	defer cp.Close()

	if err := cp.Initial(); err != nil {
		t.Fatal(err)
	}

	select {
	case <-proxy.hit:
		t.Fatalf("expected no startup health check when lazy=true, got %d call(s)", proxy.calls.Load())
	case <-time.After(150 * time.Millisecond):
	}

	// Reload while still idle should also skip health check
	cp.setProxies([]C.Proxy{proxy})
	select {
	case <-proxy.hit:
		t.Fatalf("expected no reload health check while idle and lazy=true, got %d call(s)", proxy.calls.Load())
	case <-time.After(150 * time.Millisecond):
	}

	// First Touch should trigger an async health check
	cp.Touch()
	select {
	case <-proxy.hit:
	case <-time.After(500 * time.Millisecond):
		t.Fatalf("expected health check on first Touch() when lazy=true")
	}
}

func TestHealthCheckNonLazyProbesOnStartup(t *testing.T) {
	proxy := &testCountingProxy{hit: make(chan struct{})}
	hc := NewHealthCheck([]C.Proxy{proxy}, "http://example.com/generate_204", 1000, 300, false, nil)
	cp, err := NewCompatibleProvider("eager-test", []C.Proxy{proxy}, hc)
	if err != nil {
		t.Fatal(err)
	}
	defer cp.Close()

	if err := cp.Initial(); err != nil {
		t.Fatal(err)
	}

	select {
	case <-proxy.hit:
	case <-time.After(500 * time.Millisecond):
		t.Fatalf("expected immediate startup health check when lazy=false")
	}
}
