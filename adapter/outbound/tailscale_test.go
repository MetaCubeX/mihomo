//go:build with_gvisor && !no_tailscale

package outbound

import (
	"net/netip"
	"testing"

	C "github.com/metacubex/mihomo/constant"
)

func TestTailscaleNeedResolve(t *testing.T) {
	v4 := netip.MustParseAddr("192.168.1.10")
	v4In6 := netip.MustParseAddr("::ffff:192.168.1.10")
	v6 := netip.MustParseAddr("fd00::10")

	testCases := []struct {
		name             string
		host             string
		dstIP            netip.Addr
		prefer           C.DNSPrefer
		remoteDnsResolve bool
		want             bool
	}{
		{name: "ip only", dstIP: v4, want: false},
		{name: "ip only with remote-dns-resolve", dstIP: v4, remoteDnsResolve: true, want: false},
		{name: "domain unresolved", host: "nas.example.com", want: true},
		{name: "domain resolved", host: "nas.example.com", dstIP: v4, want: false},
		{name: "domain resolved v6", host: "nas.example.com", dstIP: v6, want: false},
		{name: "domain resolved with remote-dns-resolve", host: "nas.example.com", dstIP: v4, remoteDnsResolve: true, want: true},
		{name: "ipv4 only with v4", host: "nas.example.com", dstIP: v4, prefer: C.IPv4Only, want: false},
		{name: "ipv4 only with v4-mapped", host: "nas.example.com", dstIP: v4In6, prefer: C.IPv4Only, want: false},
		{name: "ipv4 only with v6", host: "nas.example.com", dstIP: v6, prefer: C.IPv4Only, want: true},
		{name: "ipv6 only with v6", host: "nas.example.com", dstIP: v6, prefer: C.IPv6Only, want: false},
		{name: "ipv6 only with v4", host: "nas.example.com", dstIP: v4, prefer: C.IPv6Only, want: true},
		{name: "ipv6 only with v4-mapped", host: "nas.example.com", dstIP: v4In6, prefer: C.IPv6Only, want: true},
		{name: "ipv6 prefer with v4", host: "nas.example.com", dstIP: v4, prefer: C.IPv6Prefer, want: false},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			metadata := &C.Metadata{Host: tc.host, DstIP: tc.dstIP, DstPort: 22}
			if got := tailscaleNeedResolve(metadata, tc.prefer, tc.remoteDnsResolve); got != tc.want {
				t.Errorf("tailscaleNeedResolve() = %v, want %v", got, tc.want)
			}
		})
	}
}
