package executor

import (
	"context"
	"io"
	"net"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/adapter/provider"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/tunnel"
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

// Closing this adapter also tears down its active connection.
type pipeOutbound struct {
	*outbound.Direct
	client net.Conn
}

func (p *pipeOutbound) DialContext(context.Context, *C.Metadata) (C.Conn, error) {
	return outbound.NewConn(p.client, p), nil
}

func (p *pipeOutbound) Close() error {
	return p.client.Close()
}

func TestReplacedProviderKeepsActiveConnection(t *testing.T) {
	install := func(proxy C.Proxy) {
		t.Helper()
		proxies := []C.Proxy{proxy}
		pd, err := provider.NewCompatibleProvider("web", proxies, provider.NewHealthCheck(proxies, "", 0, 0, false, nil))
		if err != nil {
			t.Fatal(err)
		}
		updateProxies(map[string]C.Proxy{proxy.Name(): proxy}, map[string]P.ProxyProvider{"web": pd})
	}

	client, peer := net.Pipe()
	defer client.Close()
	defer peer.Close()
	if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	go io.Copy(peer, peer)

	install(adapter.NewProxy(outbound.NewAutoCloseProxyAdapter(&pipeOutbound{outbound.NewDirect(), client})))
	defer updateProxies(nil, nil)
	conn, err := tunnel.Providers()["web"].Proxies()[0].DialContext(context.Background(), &C.Metadata{NetWork: C.TCP})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	exchange := func(msg string) {
		t.Helper()
		if _, err := io.WriteString(conn, msg); err != nil {
			t.Fatalf("write %q: %v", msg, err)
		}
		buf := make([]byte, len(msg))
		if _, err := io.ReadFull(conn, buf); err != nil {
			t.Fatalf("read %q: %v", msg, err)
		}
		if string(buf) != msg {
			t.Fatalf("got %q, want %q", buf, msg)
		}
	}

	exchange("before")
	install(adapter.NewProxy(outbound.NewDirect()))
	runtime.GC()
	exchange("after")
}
