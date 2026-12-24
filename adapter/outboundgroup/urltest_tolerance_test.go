package outboundgroup

import (
	"testing"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"

	"github.com/stretchr/testify/require"
)

type stubDelayProxy struct {
	C.Proxy
	name  string
	alive bool
	delay uint16
}

func (p *stubDelayProxy) Name() string                      { return p.name }
func (p *stubDelayProxy) AliveForTestUrl(string) bool       { return p.alive }
func (p *stubDelayProxy) LastDelayForTestUrl(string) uint16 { return p.delay }

type stubProvider struct {
	P.ProxyProvider
	proxies []C.Proxy
}

func (p *stubProvider) Name() string               { return "stub" }
func (p *stubProvider) VehicleType() P.VehicleType { return P.Compatible }
func (p *stubProvider) Proxies() []C.Proxy         { return p.proxies }
func (p *stubProvider) Version() uint32            { return 1 }
func (p *stubProvider) Touch()                     {}

func TestURLTest_ToleranceComparisonDoesNotOverflowUint16(t *testing.T) {
	t.Run("live untested node is not replaced by dead proxies[0] on uint16 wrap-around", func(t *testing.T) {
		p0Dead := &stubDelayProxy{Proxy: adapter.NewProxy(outbound.NewDirect()), name: "p0-dead", alive: false, delay: 0xffff}
		p1Live := &stubDelayProxy{Proxy: adapter.NewProxy(outbound.NewDirect()), name: "p1-live", alive: true, delay: 0xffff}

		ut, err := NewURLTest(
			GroupCommonOption{Name: "ut-overflow-dead"},
			URLTestOption{Tolerance: 150},
			adapter.NewProxy(outbound.NewDirect()),
			[]P.ProxyProvider{&stubProvider{proxies: []C.Proxy{p0Dead, p1Live}}},
		)
		require.NoError(t, err)
		ut.fastNode = p1Live

		got := ut.fast(false)
		require.Equal(t, "p1-live", got.Name(), "uint16(65535)+150 must not wrap around and switch a live node to dead proxies[0]")
	})

	t.Run("high latency within tolerance does not wrap around and trigger switch", func(t *testing.T) {
		p0 := &stubDelayProxy{Proxy: adapter.NewProxy(outbound.NewDirect()), name: "p0", alive: true, delay: 65450}
		p1 := &stubDelayProxy{Proxy: adapter.NewProxy(outbound.NewDirect()), name: "p1", alive: true, delay: 65500}

		ut, err := NewURLTest(
			GroupCommonOption{Name: "ut-overflow-tol"},
			URLTestOption{Tolerance: 150},
			adapter.NewProxy(outbound.NewDirect()),
			[]P.ProxyProvider{&stubProvider{proxies: []C.Proxy{p0, p1}}},
		)
		require.NoError(t, err)
		ut.fastNode = p1

		// 65500 - 65450 == 50 <= tolerance(150); must stay on p1.
		got := ut.fast(false)
		require.Equal(t, "p1", got.Name(), "uint16(65450)+150 wraps to 64 and must not bypass tolerance")
	})
}
