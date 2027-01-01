package dialer

import (
	"net/netip"
	"testing"
)

func TestHasIPv6Source(t *testing.T) {
	tests := []struct {
		name      string
		addresses []netip.Prefix
		want      bool
	}{
		{
			name: "IPv4 and link-local IPv6",
			addresses: []netip.Prefix{
				netip.MustParsePrefix("192.0.2.1/24"),
				netip.MustParsePrefix("fe80::1/64"),
			},
		},
		{
			name:      "IPv4-mapped IPv6",
			addresses: []netip.Prefix{netip.MustParsePrefix("::ffff:192.0.2.1/128")},
		},
		{
			name:      "global IPv6",
			addresses: []netip.Prefix{netip.MustParsePrefix("2001:db8::1/64")},
			want:      true,
		},
		{
			name:      "unique-local IPv6 can be routed",
			addresses: []netip.Prefix{netip.MustParsePrefix("fd00::1/64")},
			want:      true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := hasIPv6Source(test.addresses); got != test.want {
				t.Fatalf("hasIPv6Source(%v) = %v, want %v", test.addresses, got, test.want)
			}
		})
	}
}

func TestIPv6RouteUnavailableLeavesIPv4(t *testing.T) {
	for _, ip := range []string{"192.0.2.10", "::ffff:192.0.2.10"} {
		t.Run(ip, func(t *testing.T) {
			address := netip.MustParseAddr(ip)
			if IPv6RouteUnavailable(address) {
				t.Fatalf("IPv6 route check rejected IPv4 destination %v", address)
			}
		})
	}
}
