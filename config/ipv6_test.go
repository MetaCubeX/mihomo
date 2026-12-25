package config

import (
	"testing"

	"github.com/metacubex/mihomo/component/ipv6"
)

func TestRawIPv6Mode(t *testing.T) {
	tests := []struct {
		name    string
		yaml    string
		wantTop ipv6.Mode
		wantDNS ipv6.Mode
	}{
		{"default", "mixed-port: 7890\n", ipv6.On, ipv6.Auto},
		{"top true", "ipv6: true\n", ipv6.On, ipv6.Auto},
		{"top false", "ipv6: false\n", ipv6.Off, ipv6.Auto},
		{"top auto", "ipv6: auto\n", ipv6.Auto, ipv6.Auto},
		{"dns auto", "dns:\n  ipv6: auto\n", ipv6.On, ipv6.Auto},
		{"dns false", "dns:\n  ipv6: false\n", ipv6.On, ipv6.Off},
		{"dns false with top auto", "ipv6: auto\ndns:\n  ipv6: false\n", ipv6.Auto, ipv6.Off},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			raw, err := UnmarshalRawConfig([]byte(test.yaml))
			if err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			if raw.IPv6 != test.wantTop {
				t.Fatalf("raw ipv6 = %v, want %v", raw.IPv6, test.wantTop)
			}
			if raw.DNS.IPv6 != test.wantDNS {
				t.Fatalf("raw dns.ipv6 = %v, want %v", raw.DNS.IPv6, test.wantDNS)
			}
		})
	}
}

func TestRawIPv6ModeInvalid(t *testing.T) {
	for _, document := range []string{
		"ipv6: sometimes\n",
		"dns:\n  ipv6: sometimes\n",
	} {
		if _, err := UnmarshalRawConfig([]byte(document)); err == nil {
			t.Fatalf("unmarshal %q unexpectedly succeeded", document)
		}
	}
}

func TestParseIPV6Off(t *testing.T) {
	raw, err := UnmarshalRawConfig([]byte(`
ipv6: false
dns:
  fake-ip-range6: fdfe:dcba:9876::1/64
tun:
  inet6-address:
    - fdfe:dcba:9877::1/126
`))
	if err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	parseIPV6(raw)
	if raw.DNS.FakeIPRange6 != "" {
		t.Fatalf("fake-ip-range6 = %q, want empty", raw.DNS.FakeIPRange6)
	}
	if len(raw.Tun.Inet6Address) != 0 {
		t.Fatalf("tun inet6-address = %v, want empty", raw.Tun.Inet6Address)
	}
}

func TestParseIPV6AutoAvailable(t *testing.T) {
	t.Setenv("SKIP_SYSTEM_IPV6_CHECK", "1")
	raw, err := UnmarshalRawConfig([]byte(`
ipv6: auto
dns:
  fake-ip-range6: fdfe:dcba:9876::1/64
tun:
  inet6-address:
    - fdfe:dcba:9877::1/126
`))
	if err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	parseIPV6(raw)
	if raw.DNS.FakeIPRange6 == "" {
		t.Fatal("fake-ip-range6 should be kept while IPv6 is available")
	}
	if len(raw.Tun.Inet6Address) == 0 {
		t.Fatal("tun inet6-address should be kept while IPv6 is available")
	}
}
