package outboundgroup

import (
	"testing"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"

	"github.com/stretchr/testify/require"
)

// testedProxy stands for a proxy whose last health check gave delay; zero
// means it failed.
type testedProxy struct {
	C.Proxy
	name  string
	delay uint16
}

func (p *testedProxy) Name() string                { return p.name }
func (p *testedProxy) AliveForTestUrl(string) bool { return p.delay > 0 }
func (p *testedProxy) LastDelayForTestUrl(string) uint16 {
	if p.delay == 0 {
		return 0xffff
	}
	return p.delay
}

func tested(name string, delay uint16) *testedProxy {
	return &testedProxy{Proxy: adapter.NewProxy(outbound.NewDirect()), name: name, delay: delay}
}

// refreshingProvider replaces its proxies, as a subscription update does:
// new objects under the same names, the old ones no longer health checked.
type refreshingProvider struct {
	P.ProxyProvider
	proxies []C.Proxy
	version uint32
}

func (p *refreshingProvider) Name() string               { return "sub" }
func (p *refreshingProvider) VehicleType() P.VehicleType { return P.HTTP }
func (p *refreshingProvider) Proxies() []C.Proxy         { return p.proxies }
func (p *refreshingProvider) Version() uint32            { return p.version }
func (p *refreshingProvider) Touch()                     {}
func (p *refreshingProvider) refresh(proxies ...C.Proxy) {
	p.proxies = proxies
	p.version++
}

func newTestURLTest(t *testing.T, pd P.ProxyProvider) *URLTest {
	t.Helper()
	u, err := NewURLTest(GroupCommonOption{Name: "auto", URL: testUrl}, URLTestOption{Tolerance: 50},
		adapter.NewProxy(outbound.NewDirect()), []P.ProxyProvider{pd})
	require.NoError(t, err)
	return u
}

// After a subscription update the group must judge its node by the new
// object's checks: the old one keeps its last good delay forever, so a node
// that dies after the update would otherwise be kept while others are alive.
func TestURLTestLeavesANodeThatDiedAfterAProviderUpdate(t *testing.T) {
	pd := &refreshingProvider{}
	pd.refresh(tested("tw", 80), tested("hk", 50))
	u := newTestURLTest(t, pd)
	require.Equal(t, "hk", u.fast(false).Name())

	pd.refresh(tested("tw", 80), tested("hk", 0))
	u.fastSingle.Reset()

	require.Equal(t, "tw", u.fast(false).Name())
}

// Within tolerance the group keeps its node across an update, and keeps
// the new object for it, not the one the provider dropped.
func TestURLTestKeepsItsNodeAcrossAProviderUpdate(t *testing.T) {
	pd := &refreshingProvider{}
	pd.refresh(tested("tw", 80), tested("hk", 50))
	u := newTestURLTest(t, pd)
	require.Equal(t, "hk", u.fast(false).Name())

	hk := tested("hk", 90)
	pd.refresh(tested("tw", 60), hk)
	u.fastSingle.Reset()

	require.Same(t, C.Proxy(hk), u.fast(false))
}

// The node first in the list is as much a member as any other: being first
// must not make the group drop it within tolerance.
func TestURLTestKeepsTheFirstNodeWithinTolerance(t *testing.T) {
	pd := &refreshingProvider{}
	pd.refresh(tested("hk", 50), tested("tw", 80))
	u := newTestURLTest(t, pd)
	require.Equal(t, "hk", u.fast(false).Name())

	pd.refresh(tested("hk", 70), tested("tw", 40))
	u.fastSingle.Reset()

	require.Equal(t, "hk", u.fast(false).Name())
}
