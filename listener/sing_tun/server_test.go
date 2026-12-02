package sing_tun

import (
	"net/netip"
	"testing"
)

func TestCDialerInterfaceFinderDoesNotBindRouteExcludedDestination(t *testing.T) {
	tunRouteExcludeSet, err := buildTunRouteExcludeSet(true, []netip.Prefix{
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("fd7a:115c:a1e0::/48"),
	})
	if err != nil {
		t.Fatal(err)
	}
	finder := &cDialerInterfaceFinder{
		tunRouteExcludeSet: tunRouteExcludeSet,
	}

	for _, destination := range []netip.Addr{
		netip.MustParseAddr("100.100.100.100"),
		netip.MustParseAddr("fd7a:115c:a1e0::1234"),
	} {
		if interfaceName := finder.FindInterfaceName(destination); interfaceName != "" {
			t.Fatalf("FindInterfaceName(%s) = %q, want no forced interface", destination, interfaceName)
		}
	}
}

func TestCDialerInterfaceFinderRequiresAutoRouteForExcludedDestination(t *testing.T) {
	tunRouteExcludeSet, err := buildTunRouteExcludeSet(false, []netip.Prefix{
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("fd7a:115c:a1e0::/48"),
	})
	if err != nil {
		t.Fatal(err)
	}
	finder := &cDialerInterfaceFinder{tunRouteExcludeSet: tunRouteExcludeSet}

	for _, destination := range []netip.Addr{
		netip.MustParseAddr("100.100.100.100"),
		netip.MustParseAddr("fd7a:115c:a1e0::1234"),
	} {
		if finder.isRouteExcluded(destination) {
			t.Fatalf("route exclusion must not affect %s when auto-route is disabled", destination)
		}
	}
}
