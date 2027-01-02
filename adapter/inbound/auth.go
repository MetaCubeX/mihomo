package inbound

import (
	"net"
	"net/netip"

	C "github.com/metacubex/mihomo/constant"
)

var skipAuthPrefixes []netip.Prefix

func SetSkipAuthPrefixes(prefixes []netip.Prefix) {
	prefixesMu.Lock()
	defer prefixesMu.Unlock()
	skipAuthPrefixes = append(prefixes[:0:0], prefixes...)
}

func SkipAuthPrefixes() []netip.Prefix {
	prefixesMu.RLock()
	defer prefixesMu.RUnlock()
	return append(skipAuthPrefixes[:0:0], skipAuthPrefixes...)
}

func SkipAuthRemoteAddr(addr net.Addr) bool {
	m := C.Metadata{}
	if err := m.SetRemoteAddr(addr); err != nil {
		return false
	}
	return skipAuth(m.AddrPort().Addr())
}

func SkipAuthRemoteAddress(addr string) bool {
	m := C.Metadata{}
	if err := m.SetRemoteAddress(addr); err != nil {
		return false
	}
	return skipAuth(m.AddrPort().Addr())
}

func skipAuth(addr netip.Addr) bool {
	prefixesMu.RLock()
	defer prefixesMu.RUnlock()
	return prefixesContains(skipAuthPrefixes, addr)
}
