package config_test

import (
	"testing"

	"github.com/metacubex/mihomo/component/ipv6"
	"github.com/metacubex/mihomo/hub/executor"
)

func TestParseIPv6AutoConfig(t *testing.T) {
	t.Setenv("SKIP_SYSTEM_IPV6_CHECK", "1")
	cfg, err := executor.ParseWithBytes([]byte(`
ipv6: auto
dns:
  enable: true
  ipv6: auto
  enhanced-mode: fake-ip
  fake-ip-range6: fdfe:dcba:9876::1/64
  nameserver:
    - 223.5.5.5
`))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if cfg.General.IPv6 != ipv6.Auto {
		t.Fatalf("general ipv6 = %v, want auto", cfg.General.IPv6)
	}
	if cfg.DNS.IPv6 != ipv6.Auto {
		t.Fatalf("dns ipv6 = %v, want auto", cfg.DNS.IPv6)
	}
	if cfg.DNS.FakeIPPool6 == nil {
		t.Fatal("fake ipv6 pool should be created while IPv6 is available")
	}
}

func TestDNSIPv6DefaultsToAuto(t *testing.T) {
	t.Setenv("SKIP_SYSTEM_IPV6_CHECK", "1")
	cfg, err := executor.ParseWithBytes([]byte(`ipv6: auto
dns:
  enable: true
  nameserver:
    - 223.5.5.5
`))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if cfg.DNS.IPv6 != ipv6.Auto {
		t.Fatalf("dns ipv6 = %v, want default auto", cfg.DNS.IPv6)
	}
	if cfg.DNS.IPv6.Enabled() != true {
		t.Fatal("default dns.ipv6: auto should follow an available IPv6 network")
	}
}
