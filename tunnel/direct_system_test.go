package tunnel

import (
	"context"
	"net/netip"
	"testing"

	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	RC "github.com/metacubex/mihomo/rules/common"
)

type stageResolver struct {
	resolver.Resolver
	ip    netip.Addr
	calls int
}

type stageProxy struct {
	C.Proxy
	name string
}

func (p stageProxy) Name() string                     { return p.name }
func (p stageProxy) Type() C.AdapterType              { return C.Direct }
func (p stageProxy) Unwrap(*C.Metadata, bool) C.Proxy { return nil }
func (p stageProxy) SupportUDP() bool                 { return true }

func (r *stageResolver) Invalid() bool { return true }
func (r *stageResolver) LookupIPv4(context.Context, string) ([]netip.Addr, error) {
	r.calls++
	return []netip.Addr{r.ip}, nil
}
func (r *stageResolver) LookupIP(c context.Context, h string) ([]netip.Addr, error) {
	return r.LookupIPv4(c, h)
}

type fakeMapper struct {
	resolver.Enhancer
	fake netip.Addr
}

func (m fakeMapper) MappingEnabled() bool        { return true }
func (m fakeMapper) IsFakeIP(ip netip.Addr) bool { return ip == m.fake }
func (m fakeMapper) FindHostByIP(ip netip.Addr) (string, bool) {
	return "original.example", ip == m.fake
}

func TestRuleResolutionBeforeDirectResolution(t *testing.T) {
	oldP, oldRules, oldMode := proxies, rules, mode
	oldD, oldS, old6, oldMapper := resolver.DefaultResolver, resolver.DirectSystemResolver, resolver.DisableIPv6, resolver.DefaultHostMapper
	defer func() {
		proxies, rules, mode = oldP, oldRules, oldMode
		resolver.DefaultResolver, resolver.DirectSystemResolver, resolver.DisableIPv6, resolver.DefaultHostMapper = oldD, oldS, old6, oldMapper
	}()
	ruleDNS := &stageResolver{ip: netip.MustParseAddr("192.0.2.90")}
	systemDNS := &stageResolver{ip: netip.MustParseAddr("198.51.100.90")}
	resolver.DefaultResolver, resolver.DirectSystemResolver, resolver.DisableIPv6 = ruleDNS, systemDNS, true
	ipRule, err := RC.NewIPCIDR("192.0.2.0/24", "DIRECT")
	if err != nil {
		t.Fatal(err)
	}
	proxies = map[string]C.Proxy{"DIRECT": stageProxy{name: "DIRECT"}, "OTHER": stageProxy{name: "OTHER"}}
	rules = []C.Rule{ipRule, RC.NewMatch("OTHER")}
	mode = Rule
	fakeIP := netip.MustParseAddr("198.18.0.42")
	resolver.DefaultHostMapper = fakeMapper{fake: fakeIP}
	m := &C.Metadata{DstIP: fakeIP, NetWork: C.UDP, Type: C.INNER}
	if err := preHandleMetadata(m); err != nil {
		t.Fatal(err)
	}
	if m.Host != "original.example" || m.DstIP.IsValid() || m.DNSMode != C.DNSFakeIP {
		t.Fatalf("fake IP not restored: %+v", m)
	}
	selected, matched, err := resolveMetadata(m)
	if err != nil || selected.Name() != "DIRECT" || matched != ipRule || ruleDNS.calls != 1 || systemDNS.calls != 0 {
		t.Fatalf("rules changed: selected=%v rule=%v err=%v", selected, matched, err)
	}
	// Actual leaf re-resolution is exercised by outbound.TestDirectSystemAtActualLeaf.
	// This stage must never consult that resolver, even though it returns an IP
	// which would select a different rule.
	if m.DstIP != ruleDNS.ip || systemDNS.calls != 0 {
		t.Fatal("rule stage consulted system DNS")
	}
}
