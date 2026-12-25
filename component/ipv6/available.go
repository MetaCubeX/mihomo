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

// Available reports whether this machine currently has IPv6 connectivity.
// A global unicast IPv6 address outside the unique-local range on an up,
// non-loopback interface counts as connectivity. Link-local and unique-local
// addresses (fc00::/7) do not count, which also keeps mihomo's own ULA tunnel
// address from holding auto on by itself.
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
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			prefix, err := netip.ParsePrefix(addr.String())
			if err != nil {
				continue
			}
			if usableIPv6(prefix.Addr()) {
				return true
			}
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
