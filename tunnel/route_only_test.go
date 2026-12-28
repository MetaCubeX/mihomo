package tunnel

import (
	"net/netip"
	"testing"

	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
)

type oneName struct{ resolver.Enhancer }

func (oneName) MappingEnabled() bool                   { return true }
func (oneName) FakeIPEnabled() bool                    { return false }
func (oneName) IsFakeIP(netip.Addr) bool               { return false }
func (oneName) FindHostByIP(netip.Addr) (string, bool) { return "other.example.com", true }

// The name found by the address serves the rules; with redir-host-route-only
// the connection still goes to the address.
func TestRedirHostRouteOnly(t *testing.T) {
	old := resolver.DefaultHostMapper
	resolver.DefaultHostMapper = oneName{}
	defer func() { resolver.DefaultHostMapper = old; SetRedirHostRouteOnly(false) }()
	for only, want := range map[bool]string{false: "other.example.com:443", true: "192.0.2.1:443"} {
		SetRedirHostRouteOnly(only)
		m := &C.Metadata{DstIP: netip.MustParseAddr("192.0.2.1"), DstPort: 443}
		if err := preHandleMetadata(m); err != nil {
			t.Fatal(err)
		}
		if m.RemoteAddress() != want || m.RuleHost() != "other.example.com" {
			t.Errorf("route only %v: dials %s, rules see %q", only, m.RemoteAddress(), m.RuleHost())
		}
		// UDP is sniffed first: the rules keep the sniffed name.
		m = &C.Metadata{NetWork: C.UDP, DstIP: netip.MustParseAddr("192.0.2.1"), DstPort: 443, SniffHost: "real.example.com"}
		if err := preHandleMetadata(m); err != nil {
			t.Fatal(err)
		}
		if m.RuleHost() != "real.example.com" {
			t.Errorf("route only %v: rules see %q instead of the sniffed name", only, m.RuleHost())
		}
	}
}
