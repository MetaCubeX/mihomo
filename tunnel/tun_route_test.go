package tunnel

import (
	"net/netip"
	"testing"

	C "github.com/metacubex/mihomo/constant"
	R "github.com/metacubex/mihomo/rules/common"
	"github.com/metacubex/mihomo/rules/wrapper"
)

type testTUNRouteAdapter struct {
	C.ProxyAdapter
}

func (*testTUNRouteAdapter) IPv6RouteUnavailable(netip.Addr) bool { return true }

type testTUNProxy struct {
	C.Proxy
	kind    C.AdapterType
	adapter C.ProxyAdapter
}

func (p testTUNProxy) Type() C.AdapterType     { return p.kind }
func (p testTUNProxy) Adapter() C.ProxyAdapter { return p.adapter }

func TestMatchTUNDirectWithUncertainHost(t *testing.T) {
	direct := &testTUNRouteAdapter{}
	otherDirect := &testTUNRouteAdapter{}
	proxies := map[string]C.Proxy{
		"DIRECT":       testTUNProxy{kind: C.Direct, adapter: direct},
		"OTHER-DIRECT": testTUNProxy{kind: C.Direct, adapter: otherDirect},
		"PROXY":        testTUNProxy{kind: C.Socks5},
	}
	metadata := C.Metadata{
		Type:    C.TUN,
		NetWork: C.TCP,
		DstIP:   netip.MustParseAddr("2001:db8:100::10"),
		DstPort: 443,
	}
	domainDirect := R.NewDomainSuffix("example.com", "DIRECT")
	domainOtherDirect := R.NewDomainSuffix("example.com", "OTHER-DIRECT")
	domainProxy := R.NewDomainSuffix("example.com", "PROXY")
	ipDirect, err := R.NewIPCIDR("2001:db8:100::/48", "DIRECT", R.WithIPCIDRNoResolve(true))
	if err != nil {
		t.Fatal(err)
	}
	ipOtherDirect, err := R.NewIPCIDR("2001:db8:100::/48", "OTHER-DIRECT", R.WithIPCIDRNoResolve(true))
	if err != nil {
		t.Fatal(err)
	}
	ipNotMatching, err := R.NewIPCIDR("2001:db8:200::/48", "DIRECT", R.WithIPCIDRNoResolve(true))
	if err != nil {
		t.Fatal(err)
	}
	processProxy, err := R.NewProcess("browser", "PROXY", C.ProcessName)
	if err != nil {
		t.Fatal(err)
	}
	disabledProcessRule := wrapper.NewRuleWrapper(processProxy)
	disabledProcessRule.SetDisabled(true)
	matchProxy := R.NewMatch("PROXY")
	tests := []struct {
		name      string
		sniffHost bool
		rules     []C.Rule
		want      tunDirectRoute
	}{
		{
			name: "domain and literal IP choose the same direct adapter", sniffHost: true,
			rules: []C.Rule{domainDirect, ipDirect, matchProxy}, want: direct,
		},
		{
			name: "domain proxy could match after sniffing", sniffHost: true,
			rules: []C.Rule{domainProxy, ipDirect, matchProxy},
		},
		{
			name: "domain and literal IP choose distinct direct adapters", sniffHost: true,
			rules: []C.Rule{domainOtherDirect, ipDirect, matchProxy},
		},
		{
			name: "later literal IP selects a different custom direct adapter", sniffHost: true,
			rules: []C.Rule{domainDirect, ipOtherDirect, matchProxy},
		},
		{
			name: "only the sniffed host could select direct", sniffHost: true,
			rules: []C.Rule{domainDirect, ipNotMatching, matchProxy},
		},
		{
			name: "process decision is unavailable before TCP accept", sniffHost: true,
			rules: []C.Rule{processProxy, ipDirect, matchProxy},
		},
		{
			name: "disabled process rule does not affect selection", sniffHost: true,
			rules: []C.Rule{disabledProcessRule, domainDirect, ipDirect, matchProxy}, want: direct,
		},
		{
			name: "a later proxy rule cannot override a decisive IP match", sniffHost: true,
			rules: []C.Rule{ipDirect, domainProxy, matchProxy}, want: direct,
		},
		{
			name:  "domain proxy cannot match a literal IP without sniffing",
			rules: []C.Rule{domainProxy, ipDirect, matchProxy}, want: direct,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := matchTUNDirect(&metadata, test.sniffHost, test.rules, proxies)
			if got != test.want {
				t.Fatalf("selected direct adapter = %v, want %v", got, test.want)
			}
		})
	}
}
