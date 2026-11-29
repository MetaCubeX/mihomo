package config

import (
	"net/netip"
	"testing"

	"github.com/metacubex/mihomo/component/fakeip"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseFakeIPRulesSrcIP(t *testing.T) {
	rules, err := parseFakeIPRules([]string{
		"SRC-IP-CIDR,172.16.12.0/24,real-ip",
		"SRC-IP-SUFFIX,0.0.0.5/8,real-ip",
		"DOMAIN-SUFFIX,example.com,real-ip",
		"MATCH,fake-ip",
	}, nil)
	require.NoError(t, err)
	require.Len(t, rules, 4)

	skipper := &fakeip.Skipper{Rules: rules}
	assert.True(t, skipper.ShouldSkipped("graph.facebook.com", netip.MustParseAddr("172.16.12.42")))
	assert.True(t, skipper.ShouldSkipped("graph.facebook.com", netip.MustParseAddr("10.0.0.5")))
	assert.False(t, skipper.ShouldSkipped("graph.facebook.com", netip.MustParseAddr("192.168.1.10")))
	assert.False(t, skipper.ShouldSkipped("graph.facebook.com"))
	assert.True(t, skipper.ShouldSkipped("api.example.com", netip.MustParseAddr("192.168.1.10")))
}

func TestParseFakeIPRulesRejectsDstIP(t *testing.T) {
	_, err := parseFakeIPRules([]string{
		"IP-CIDR,1.1.1.0/24,real-ip",
	}, nil)
	require.Error(t, err)
}
