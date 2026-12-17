package outboundgroup

import (
	"encoding/json"
	"sync"
	"testing"

	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
)

type fallbackTestProxy struct {
	C.Proxy
	name     string
	provider string
	mu       sync.Mutex
	failures uint32
	healthy  bool
}

func (p *fallbackTestProxy) Adapter() C.ProxyAdapter { return nil }
func (p *fallbackTestProxy) ProxyInfo() C.ProxyInfo  { return C.ProxyInfo{ProviderName: p.provider} }
func (p *fallbackTestProxy) Name() string            { return p.name }
func (p *fallbackTestProxy) AliveForTestUrl(string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.healthy
}
func (p *fallbackTestProxy) AliveForTestUrlWithThreshold(_ string, threshold uint32) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.healthy || (p.failures > 0 && p.failures < threshold)
}
func (p *fallbackTestProxy) check(ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.healthy = ok
	if ok {
		p.failures = 0
	} else {
		p.failures++
	}
}

type fallbackTestProvider struct {
	P.ProxyProvider
	proxies []C.Proxy
	version uint32
}

func (p *fallbackTestProvider) Proxies() []C.Proxy     { return p.proxies }
func (p *fallbackTestProvider) Version() uint32        { return p.version }
func (p *fallbackTestProvider) Touch()                 {}
func (p *fallbackTestProvider) HealthCheckURL() string { return "" }

func (p *fallbackTestProvider) VehicleType() P.VehicleType { return P.Inline }

func newFallbackTest(t *testing.T, opt FallbackOption, proxies ...C.Proxy) (*Fallback, *fallbackTestProvider) {
	t.Helper()
	provider := &fallbackTestProvider{proxies: proxies, version: 1}
	f, err := NewFallback(GroupCommonOption{Name: "test", URL: "https://example.com"}, opt, proxies[0], []P.ProxyProvider{provider})
	if err != nil {
		t.Fatal(err)
	}
	return f, provider
}

func fallbackWant(t *testing.T, f *Fallback, want string) {
	t.Helper()
	if got := f.Now(); got != want {
		t.Fatalf("Now() = %q, want %q", got, want)
	}
}

func TestFallbackNonPreemptive(t *testing.T) {
	a := &fallbackTestProxy{name: "a"}
	b := &fallbackTestProxy{name: "b"}
	a.check(true)
	b.check(true)
	f, provider := newFallbackTest(t, FallbackOption{NonPreemptive: true}, a, b)
	fallbackWant(t, f, "a")
	a.check(false)
	fallbackWant(t, f, "b")
	a.check(true)
	fallbackWant(t, f, "b")
	provider.proxies = []C.Proxy{a}
	provider.version++
	fallbackWant(t, f, "a")
	a.check(false)
	fallbackWant(t, f, "a")
	provider.proxies = []C.Proxy{a, b}
	provider.version++
	fallbackWant(t, f, "b")
}

func TestFallbackThreshold(t *testing.T) {
	a := &fallbackTestProxy{name: "a"}
	b := &fallbackTestProxy{name: "b"}
	c := &fallbackTestProxy{name: "c"}
	a.check(true)
	b.check(true)
	f, _ := newFallbackTest(t, FallbackOption{FailureThreshold: 3}, a, b, c)
	fallbackWant(t, f, "a")
	a.check(false)
	for i := 0; i < 5; i++ {
		fallbackWant(t, f, "a")
	}
	a.check(false)
	fallbackWant(t, f, "a")
	a.check(false)
	fallbackWant(t, f, "b")
	a.check(true)
	fallbackWant(t, f, "a")
	a.check(false)
	a.check(false)
	a.check(false)
	b.check(false)
	b.check(false)
	b.check(false)
	c.check(true)
	fallbackWant(t, f, "c")
}

func TestFallbackManualAndReset(t *testing.T) {
	a := &fallbackTestProxy{name: "a"}
	b := &fallbackTestProxy{name: "b"}
	a.check(true)
	b.check(true)
	f, _ := newFallbackTest(t, FallbackOption{NonPreemptive: true}, a, b)
	if err := f.Set("missing"); err == nil {
		t.Fatal("accepted missing proxy")
	}
	if err := f.Set("b"); err != nil {
		t.Fatal(err)
	}
	fallbackWant(t, f, "b")
	data, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	var state struct {
		Fixed string `json:"fixed"`
	}
	if err = json.Unmarshal(data, &state); err != nil || state.Fixed != "b" {
		t.Fatalf("fixed state %s, %v", data, err)
	}
	f.ForceSet("")
	fallbackWant(t, f, "a")
	data, err = json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(data, &state); err != nil || state.Fixed != "" {
		t.Fatalf("fixed state %s, %v", data, err)
	}
}

func TestFallbackConcurrentSelection(t *testing.T) {
	a := &fallbackTestProxy{name: "a"}
	b := &fallbackTestProxy{name: "b"}
	a.check(true)
	b.check(true)
	f, _ := newFallbackTest(t, FallbackOption{NonPreemptive: true, FailureThreshold: 3}, a, b)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				switch j % 4 {
				case 0:
					_ = f.Set("b")
				case 1:
					f.ForceSet("")
				case 2:
					_ = f.Now()
				case 3:
					_, _ = json.Marshal(f)
				}
			}
		}()
	}
	wg.Wait()
}

func TestFallbackStartupAndInvalidThreshold(t *testing.T) {
	a := &fallbackTestProxy{name: "a"}
	b := &fallbackTestProxy{name: "b"}
	f, _ := newFallbackTest(t, FallbackOption{NonPreemptive: true}, a, b)
	fallbackWant(t, f, "a")
	b.check(true)
	fallbackWant(t, f, "b")
	a.check(true)
	fallbackWant(t, f, "b")
	_, err := NewFallback(GroupCommonOption{Name: "test"}, FallbackOption{FailureThreshold: -1}, a, nil)
	if err == nil {
		t.Fatal("accepted negative failure threshold")
	}
}

func TestFallbackLegacyThreshold(t *testing.T) {
	for _, threshold := range []int{0, 1} {
		a := &fallbackTestProxy{name: "a"}
		b := &fallbackTestProxy{name: "b"}
		a.check(true)
		b.check(true)
		f, _ := newFallbackTest(t, FallbackOption{FailureThreshold: threshold}, a, b)
		fallbackWant(t, f, "a")
		a.check(false)
		fallbackWant(t, f, "b")
		a.check(true)
		fallbackWant(t, f, "a")
	}
}

func TestFallbackParsedOptions(t *testing.T) {
	a := &fallbackTestProxy{name: "a"}
	b := &fallbackTestProxy{name: "b"}
	a.check(true)
	b.check(true)
	provider := &fallbackTestProvider{proxies: []C.Proxy{a, b}, version: 1}
	group, err := ParseProxyGroup(map[string]any{
		"name": "test", "type": "fallback", "use": []string{"test-provider"},
		"non-preemptive": true, "failure-threshold": 3,
	}, map[string]C.Proxy{"COMPATIBLE": a}, map[string]P.ProxyProvider{"test-provider": provider}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	f, ok := group.(*Fallback)
	if !ok {
		t.Fatalf("unexpected group %T", group)
	}
	fallbackWant(t, f, "a")
	a.check(false)
	fallbackWant(t, f, "a")
	a.check(false)
	a.check(false)
	fallbackWant(t, f, "b")
	a.check(true)
	fallbackWant(t, f, "b")
}

func TestFallbackDuplicateNames(t *testing.T) {
	a := &fallbackTestProxy{name: "same", provider: "first"}
	b := &fallbackTestProxy{name: "same", provider: "second"}
	a.check(true)
	b.check(true)
	f, provider := newFallbackTest(t, FallbackOption{NonPreemptive: true}, a, b)
	want := func(proxy C.Proxy) {
		t.Helper()
		if got := f.Unwrap(nil, false); got != proxy {
			t.Fatalf("Unwrap() = %v, want %v", got, proxy)
		}
	}
	want(a)
	a.check(false)
	want(b)
	a.check(true)
	want(b)
	replacement := &fallbackTestProxy{name: "same", provider: "second"}
	replacement.check(true)
	provider.proxies = []C.Proxy{a, replacement}
	provider.version++
	want(replacement)
}
