package executor

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/adapter/provider"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
)

type counted struct {
	*outbound.Direct
	asked *atomic.Int64
}

func (c counted) DialContext(context.Context, *C.Metadata) (C.Conn, error) {
	c.asked.Add(1)
	return nil, context.Canceled
}

// A group replaced by a new config asks nothing more, whoever still holds it.
func TestReplacedProviderStopsItsHealthCheck(t *testing.T) {
	var asked atomic.Int64
	server := adapter.NewProxy(counted{outbound.NewDirect(), &asked})
	proxies := []C.Proxy{server}
	pd, err := provider.NewCompatibleProvider("web", proxies, provider.NewHealthCheck(proxies, "http://192.0.2.1/", 100, 1, false, nil))
	if err != nil {
		t.Fatal(err)
	}
	updateProxies(nil, map[string]P.ProxyProvider{"web": pd})
	defer updateProxies(nil, nil)
	if err := pd.Initial(); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(10 * time.Second); asked.Load() < 2; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("the group in use asked %d times", asked.Load())
		}
	}
	updateProxies(nil, nil)
	time.Sleep(200 * time.Millisecond) // a check under way
	before := asked.Load()
	time.Sleep(2500 * time.Millisecond)
	if after := asked.Load(); after != before {
		t.Errorf("replaced, it asked %d times more", after-before)
	}
	_ = pd.Name() // held to the end: no finalizer helps
}
