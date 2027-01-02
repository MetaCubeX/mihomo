package inbound

import (
	"net"
	"net/netip"
	"sync"
	"testing"
)

func TestPrefixPolicyConcurrentReload(t *testing.T) {
	allowed, denied, skip := AllowedIPs(), DisAllowedIPs(), SkipAuthPrefixes()
	t.Cleanup(func() {
		SetAllowedIPs(allowed)
		SetDisAllowedIPs(denied)
		SetSkipAuthPrefixes(skip)
	})
	loopback := netip.MustParsePrefix("127.0.0.0/8")
	SetAllowedIPs([]netip.Prefix{loopback})
	SetDisAllowedIPs(nil)
	SetSkipAuthPrefixes([]netip.Prefix{loopback})
	addr := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 12345}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			SetAllowedIPs([]netip.Prefix{loopback})
			SetDisAllowedIPs(nil)
			SetSkipAuthPrefixes([]netip.Prefix{loopback})
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			if !IsRemoteAddrDisAllowed(addr) || !SkipAuthRemoteAddr(addr) {
				t.Error("unchanged policy rejected loopback during reload")
			}
			_ = AllowedIPs()
			_ = DisAllowedIPs()
			_ = SkipAuthPrefixes()
		}
	}()
	wg.Wait()
	input := []netip.Prefix{loopback}
	SetAllowedIPs(input)
	input[0] = netip.MustParsePrefix("192.0.2.0/24")
	output := AllowedIPs()
	output[0] = input[0]
	if !IsRemoteAddrDisAllowed(addr) {
		t.Fatal("caller modified the live policy through a slice alias")
	}
}

func TestPrefixPolicyPreservesSliceSemanticsAndIsolation(t *testing.T) {
	type policy struct {
		name string
		set  func([]netip.Prefix)
		get  func() []netip.Prefix
	}
	policies := []policy{
		{name: "skip-auth", set: SetSkipAuthPrefixes, get: SkipAuthPrefixes},
		{name: "lan-allowed", set: SetAllowedIPs, get: AllowedIPs},
		{name: "lan-disallowed", set: SetDisAllowedIPs, get: DisAllowedIPs},
	}
	original := []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("198.51.100.0/24"),
	}
	replacement := netip.MustParsePrefix("203.0.113.0/24")

	for _, policy := range policies {
		t.Run(policy.name, func(t *testing.T) {
			previous := policy.get()
			t.Cleanup(func() { policy.set(previous) })

			policy.set(nil)
			if got := policy.get(); got != nil {
				t.Fatalf("nil input returned non-nil slice: %#v", got)
			}

			policy.set(make([]netip.Prefix, 0))
			if got := policy.get(); got == nil || len(got) != 0 {
				t.Fatalf("non-nil empty input returned %#v", got)
			}

			input := append(make([]netip.Prefix, 0, 2), original...)
			policy.set(input)
			input[0] = replacement
			got := policy.get()
			if len(got) != len(original) || got[0] != original[0] || got[1] != original[1] {
				t.Fatalf("setter retained caller storage: %#v", got)
			}

			got[0] = replacement
			if current := policy.get(); current[0] != original[0] {
				t.Fatalf("getter exposed live storage: %#v", current)
			}
		})
	}
}
