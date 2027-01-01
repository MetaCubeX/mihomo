package dialer

import (
	"net"
	"net/netip"

	"github.com/metacubex/mihomo/component/iface"
	"github.com/metacubex/mihomo/component/resolver"
)

// IPv6RouteUnavailable checks the source addresses of the interface the Darwin
// dialer would bind to. Leave the decision to the kernel if the binding is unknown.
func IPv6RouteUnavailable(destination netip.Addr, options ...Option) bool {
	destination = destination.Unmap()
	if !destination.Is6() {
		return false
	}
	opt := applyOptions(options...)
	if DefaultSocketHook != nil || opt.netDialer != nil || opt.fallbackBind {
		return false
	}
	destination, _ = resolver.LookupIP4P(destination, "")
	if !destination.Is6() {
		return false
	}
	name := outboundInterfaceName(opt.interfaceName, destination)
	if name == "" {
		return false
	}
	bound, err := iface.ResolveInterface(name)
	if err != nil || bound.Flags&net.FlagUp == 0 || len(bound.Addresses) == 0 {
		return false
	}
	return !hasIPv6Source(bound.Addresses)
}

func hasIPv6Source(addresses []netip.Prefix) bool {
	for _, prefix := range addresses {
		addr := prefix.Addr()
		if addr.Is6() && !addr.Is4In6() && addr.IsGlobalUnicast() {
			return true
		}
	}
	return false
}
