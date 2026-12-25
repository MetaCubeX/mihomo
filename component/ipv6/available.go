package ipv6

import (
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"time"
)

// detector caches the result of a connectivity probe for a short time so that
// per-query checks (DNS, dialing) do not enumerate interfaces every time.
type detector struct {
	mu    sync.Mutex
	probe func() bool
	ttl   time.Duration
	last  time.Time
	value bool
}

func (d *detector) available() bool {
	d.mu.Lock()
	defer d.mu.Unlock()

	now := time.Now()
	if !d.last.IsZero() && now.Sub(d.last) < d.ttl {
		return d.value
	}
	d.value = d.probe()
	d.last = now
	return d.value
}

var system = &detector{
	probe: probeSystemIPv6,
	ttl:   time.Second,
}

// Available reports whether this machine currently has usable IPv6 connectivity.
// It requires a global unicast IPv6 address outside the unique-local range on an up,
// non-loopback interface and an IPv6 route to a global destination for that address.
// Link-local and unique-local addresses (fc00::/7) do not count, which also keeps
// mihomo's own ULA tunnel address from holding auto on by itself.
func Available() bool {
	if skip, _ := strconv.ParseBool(os.Getenv("SKIP_SYSTEM_IPV6_CHECK")); skip {
		return true
	}
	return system.available()
}

func probeSystemIPv6() bool {
	interfaces, err := net.Interfaces()
	if err != nil {
		// Interface enumeration may be unavailable (e.g. Android SDK 30);
		// keep the historical behaviour and assume IPv6 is usable.
		return true
	}
	var addrs []netip.Addr
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		ifaceAddrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range ifaceAddrs {
			prefix, err := netip.ParsePrefix(addr.String())
			if err != nil {
				continue
			}
			addrs = append(addrs, prefix.Addr())
		}
	}
	return anyRoutableIPv6(addrs, hasOutboundIPv6Route)
}

// probeDestination is a global IPv6 address used only for a kernel route lookup.
var probeDestination = netip.MustParseAddrPort("[2606:4700:4700::1111]:53")

// hasOutboundIPv6Route reports whether the kernel can route from local to a global IPv6
// destination. UDP connect only performs route lookup and source selection; no packet is sent.
func hasOutboundIPv6Route(local netip.Addr) bool {
	dialer := net.Dialer{
		LocalAddr: &net.UDPAddr{IP: net.IP(local.AsSlice())},
		Timeout:   200 * time.Millisecond,
	}
	conn, err := dialer.Dial("udp6", probeDestination.String())
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// anyRoutableIPv6 reports whether some usable IPv6 address has an outbound route.
// Link-local and unique-local addresses alone are never probed.
func anyRoutableIPv6(addrs []netip.Addr, route func(netip.Addr) bool) bool {
	for _, addr := range addrs {
		if usableIPv6(addr) && route(addr) {
			return true
		}
	}
	return false
}

func usableIPv6(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.Is6() || !addr.IsGlobalUnicast() {
		return false
	}
	if addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsUnspecified() {
		return false
	}
	return true
}
