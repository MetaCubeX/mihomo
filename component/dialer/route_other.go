//go:build !darwin

package dialer

import "net/netip"

func IPv6RouteUnavailable(netip.Addr, ...Option) bool {
	return false
}
