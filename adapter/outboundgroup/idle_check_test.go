package outboundgroup

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/adapter/provider"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"

	"github.com/stretchr/testify/require"
)

type observedPool struct {
	P.ProxyProvider
	touches atomic.Int32
}

func (p *observedPool) Touch() {
	p.touches.Add(1)
	p.ProxyProvider.Touch()
}

// Record selection at the TCP boundary without opening a socket.
type observedDial struct {
	C.Proxy
	name     string
	selected chan<- string
}

func (d *observedDial) Name() string { return d.name }
func (d *observedDial) DialContext(context.Context, *C.Metadata) (C.Conn, error) {
	d.selected <- d.name
	return nil, C.ErrNotSupport
}

// Exercise the real group dial, then control the result without HTTP or DNS.
type groupProbe struct {
	C.Proxy
	result error
}

func (p groupProbe) URLTest(ctx context.Context, _ string, _ utils.IntRanges[uint16]) (uint16, error) {
	_, _ = p.DialContext(ctx, &C.Metadata{})
	return 1, p.result
}

func TestNestedProviderTouch(t *testing.T) {
	const url = "https://example.invalid/"
	for _, kind := range []string{"url-test", "fallback", "select", "load-balance"} {
		t.Run(kind, func(t *testing.T) {
			dialed := make(chan string, 6)
			leaves := []C.Proxy{
				&observedDial{adapter.NewProxy(outbound.NewDirect()), "first", dialed},
				&observedDial{adapter.NewProxy(outbound.NewDirect()), "second", dialed},
			}
			pool := func(name string, entries []C.Proxy, lazy bool) P.ProxyProvider {
				p, err := provider.NewCompatibleProvider(name, entries, provider.NewHealthCheck(entries, url, 3000, 300, lazy, nil))
				require.NoError(t, err)
				t.Cleanup(func() { _ = p.Close() })
				return p
			}
			child := &observedPool{ProxyProvider: pool("inner", leaves, true)}
			providers := []P.ProxyProvider{child}
			opt := GroupCommonOption{Name: "inner", URL: url}
			var g ProxyGroup
			var err error
			switch kind {
			case "url-test":
				g, err = NewURLTest(opt, URLTestOption{}, leaves[0], providers)
			case "fallback":
				g, err = NewFallback(opt, FallbackOption{}, leaves[0], providers)
			case "select":
				g, err = NewSelector(opt, SelectorOption{}, leaves[0], providers)
			case "load-balance":
				g, err = NewLoadBalance(opt, LoadBalanceOption{Strategy: "round-robin"}, leaves[0], providers)
			}
			require.NoError(t, err)
			group := []C.Proxy{groupProbe{adapter.NewProxy(g), nil}}
			expect := func(touches int32) {
				t.Helper()
				select {
				case leaf := <-dialed:
					// The probe is still a dial and advances round robin.
					if kind == "load-balance" && touches%2 == 1 {
						require.Equal(t, "second", leaf)
					} else {
						require.Equal(t, "first", leaf)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("probe did not dial")
				}
				require.Equal(t, touches, child.touches.Load())
			}
			require.NoError(t, pool("idle", group, true).Initial())
			expect(0)
			_, _ = g.DialContext(context.Background(), &C.Metadata{})
			expect(1)
			pool("manual", group, true).HealthCheck()
			expect(2)
			require.NoError(t, pool("always", group, false).Initial())
			expect(3)
			active := pool("active", group, true)
			active.Touch()
			require.NoError(t, active.Initial())
			expect(4)

			failed := []C.Proxy{groupProbe{adapter.NewProxy(g), context.DeadlineExceeded}}
			require.NoError(t, pool("failed", failed, true).Initial())
			require.Eventually(t, func() bool { return child.touches.Load() == 5 }, 5*time.Second, time.Millisecond)
			expect(5)
		})
	}
}
