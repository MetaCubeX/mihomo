package executor

import (
	"testing"

	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/config"
)

func TestUpdateDNSDisabledResetsUseSystemHosts(t *testing.T) {
	// Simulate a previous reload with dns.enable=true and
	// use-system-hosts=true (the default).
	resolver.UseSystemHosts = true
	t.Cleanup(func() { resolver.UseSystemHosts = false })

	// Hot-reloading to dns.enable=false must match a cold boot with the
	// same config, where UseSystemHosts starts at its zero value.
	updateDNS(&config.DNS{Enable: false}, false)

	if resolver.UseSystemHosts {
		t.Fatal("UseSystemHosts should be reset to false when DNS is disabled")
	}
	if resolver.DefaultResolver != nil || resolver.DefaultHostMapper != nil || resolver.DefaultService != nil {
		t.Fatal("resolver globals should be cleared when DNS is disabled")
	}
}
