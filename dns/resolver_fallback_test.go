package dns

import (
	"context"
	"net"
	"testing"

	"github.com/metacubex/mihomo/component/resolver"

	D "github.com/miekg/dns"
)

type fallbackTestClient struct {
	address  string
	exchange func(ctx context.Context, m *D.Msg) (*D.Msg, error)
}

func (c *fallbackTestClient) ExchangeContext(ctx context.Context, m *D.Msg) (*D.Msg, error) {
	return c.exchange(ctx, m)
}

func (c *fallbackTestClient) Address() string  { return c.address }
func (c *fallbackTestClient) ResetConnection() {}

func testAMsg(q *D.Msg, ip net.IP) *D.Msg {
	return &D.Msg{
		MsgHdr: D.MsgHdr{Response: true},
		Answer: []D.RR{&D.A{
			Hdr: D.RR_Header{
				Name:   q.Question[0].Name,
				Rrtype: D.TypeA,
				Class:  D.ClassINET,
				Ttl:    60,
			},
			A: ip,
		}},
	}
}

// TestIPExchangeLazyFallbackAfterMainTimeout guards the lazy fallback path:
// the main resolvers consume the whole DefaultDNSTimeout, so the fallback must
// not inherit their already-expired context.
func TestIPExchangeLazyFallbackAfterMainTimeout(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the real DefaultDNSTimeout")
	}

	query := new(D.Msg)
	query.SetQuestion("example.com.", D.TypeA)

	main := &fallbackTestClient{
		address: "main",
		exchange: func(ctx context.Context, m *D.Msg) (*D.Msg, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}
	fallback := &fallbackTestClient{
		address: "fallback",
		exchange: func(ctx context.Context, m *D.Msg) (*D.Msg, error) {
			return testAMsg(m, net.IPv4(192, 0, 2, 1)), nil
		},
	}

	r := &Resolver{
		main:              []dnsClient{main},
		fallback:          []dnsClient{fallback},
		fallbackLazyQuery: true,
	}

	ctx, cancel := context.WithTimeout(context.Background(), resolver.DefaultDNSTimeout)
	defer cancel()

	msg, err := r.ipExchange(ctx, query)
	if err != nil {
		t.Fatalf("ipExchange returned error instead of the fallback answer: %v", err)
	}
	ips := msgToIP(msg)
	if len(ips) != 1 || ips[0].String() != "192.0.2.1" {
		t.Fatalf("unexpected fallback answer: %v", ips)
	}
}

func TestIPExchangeLazyFallbackNotStartedWhenMainSucceeds(t *testing.T) {
	query := new(D.Msg)
	query.SetQuestion("example.com.", D.TypeA)

	main := &fallbackTestClient{
		address: "main",
		exchange: func(ctx context.Context, m *D.Msg) (*D.Msg, error) {
			return testAMsg(m, net.IPv4(192, 0, 2, 2)), nil
		},
	}
	fallback := &fallbackTestClient{
		address: "fallback",
		exchange: func(ctx context.Context, m *D.Msg) (*D.Msg, error) {
			t.Error("lazy fallback must not run when the main resolver succeeds")
			return nil, nil
		},
	}

	r := &Resolver{
		main:              []dnsClient{main},
		fallback:          []dnsClient{fallback},
		fallbackLazyQuery: true,
	}

	msg, err := r.ipExchange(context.Background(), query)
	if err != nil {
		t.Fatalf("ipExchange returned error: %v", err)
	}
	ips := msgToIP(msg)
	if len(ips) != 1 || ips[0].String() != "192.0.2.2" {
		t.Fatalf("unexpected main answer: %v", ips)
	}
}
