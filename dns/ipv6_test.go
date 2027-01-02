package dns

import (
	"context"
	"net/netip"
	"testing"

	"github.com/metacubex/mihomo/component/fakeip"
	"github.com/metacubex/mihomo/component/ipv6"
	icontext "github.com/metacubex/mihomo/context"
	D "github.com/miekg/dns"
)

type countingResolver struct {
	exchanges int
}

func (r *countingResolver) LookupIP(ctx context.Context, host string) ([]netip.Addr, error) {
	return nil, nil
}

func (r *countingResolver) LookupIPv4(ctx context.Context, host string) ([]netip.Addr, error) {
	return nil, nil
}

func (r *countingResolver) LookupIPv6(ctx context.Context, host string) ([]netip.Addr, error) {
	return nil, nil
}

func (r *countingResolver) ResolveECH(ctx context.Context, host string) ([]byte, error) {
	return nil, nil
}

func (r *countingResolver) ExchangeContext(ctx context.Context, m *D.Msg) (*D.Msg, error) {
	r.exchanges++
	return m.Copy(), nil
}

func (r *countingResolver) Invalid() bool    { return false }
func (r *countingResolver) ClearCache()      {}
func (r *countingResolver) ResetConnection() {}

func TestWithResolverIPv6Gate(t *testing.T) {
	enabled := false
	stub := &countingResolver{}
	handler := withResolver(stub, func() bool { return enabled })

	question := func(qtype uint16) *D.Msg {
		msg := new(D.Msg)
		msg.SetQuestion("example.com.", qtype)
		return msg
	}

	response, err := handler(icontext.NewDNSContext(context.Background()), question(D.TypeAAAA))
	if err != nil {
		t.Fatalf("handle AAAA: %v", err)
	}
	if stub.exchanges != 0 {
		t.Fatalf("resolver was called %d times while IPv6 disabled", stub.exchanges)
	}
	if len(response.Answer) != 0 {
		t.Fatalf("AAAA answer = %v, want empty", response.Answer)
	}

	if _, err := handler(icontext.NewDNSContext(context.Background()), question(D.TypeA)); err != nil {
		t.Fatalf("handle A: %v", err)
	}
	if stub.exchanges != 1 {
		t.Fatalf("A query should be forwarded, exchanges = %d", stub.exchanges)
	}

	enabled = true
	if _, err := handler(icontext.NewDNSContext(context.Background()), question(D.TypeAAAA)); err != nil {
		t.Fatalf("handle AAAA with IPv6 enabled: %v", err)
	}
	if stub.exchanges != 2 {
		t.Fatalf("AAAA query should be forwarded, exchanges = %d", stub.exchanges)
	}
}

func TestEnhancerIPv6Gate(t *testing.T) {
	oldMode := ipv6.CurrentMode()
	defer ipv6.SetMode(oldMode)

	enhancer := NewEnhancer(EnhancerConfig{IPv6: ipv6.On})
	ipv6.SetMode(ipv6.Off)
	if enhancer.ipv6Enabled() {
		t.Fatal("DNS IPv6 should follow top-level off mode")
	}
	ipv6.SetMode(ipv6.On)
	if !enhancer.ipv6Enabled() {
		t.Fatal("DNS IPv6 should follow top-level on mode")
	}

	enhancerOff := NewEnhancer(EnhancerConfig{IPv6: ipv6.Off})
	if enhancerOff.ipv6Enabled() {
		t.Fatal("dns.ipv6: false must stay disabled")
	}
}

func TestEnhancerIPv6AutoMode(t *testing.T) {
	oldMode := ipv6.CurrentMode()
	defer ipv6.SetMode(oldMode)
	t.Setenv("SKIP_SYSTEM_IPV6_CHECK", "1")

	enhancer := NewEnhancer(EnhancerConfig{IPv6: ipv6.Auto})
	ipv6.SetMode(ipv6.On)
	if !enhancer.ipv6Enabled() {
		t.Fatal("dns.ipv6: auto should allow AAAA while IPv6 is available")
	}
	ipv6.SetMode(ipv6.Off)
	if enhancer.ipv6Enabled() {
		t.Fatal("top-level ipv6: false must keep DNS IPv6 disabled")
	}
}

func TestWithFakeIPv6Gate(t *testing.T) {
	pool6, err := fakeip.New(fakeip.Options{
		IPNet: netip.MustParsePrefix("fdfe:dcba:9876::1/64"),
		Size:  100,
	})
	if err != nil {
		t.Fatalf("create fake pool: %v", err)
	}

	enabled := false
	next := func(ctx *icontext.DNSContext, r *D.Msg) (*D.Msg, error) {
		return r.Copy(), nil
	}
	handler := withFakeIP(&fakeip.Skipper{}, nil, pool6, 1, func() bool { return enabled })(next)

	msg := new(D.Msg)
	msg.SetQuestion("example.com.", D.TypeAAAA)

	response, err := handler(icontext.NewDNSContext(context.Background()), msg)
	if err != nil {
		t.Fatalf("handle AAAA while disabled: %v", err)
	}
	if len(response.Answer) != 0 {
		t.Fatalf("AAAA answer = %v, want empty while disabled", response.Answer)
	}

	enabled = true
	response, err = handler(icontext.NewDNSContext(context.Background()), msg)
	if err != nil {
		t.Fatalf("handle AAAA while enabled: %v", err)
	}
	if len(response.Answer) != 1 {
		t.Fatalf("AAAA answer count = %d, want 1 while enabled", len(response.Answer))
	}
	if _, ok := response.Answer[0].(*D.AAAA); !ok {
		t.Fatalf("answer type = %T, want *dns.AAAA", response.Answer[0])
	}
}
