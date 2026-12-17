package resolver

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	D "github.com/miekg/dns"
)

type fakeResolver struct {
	exchange func(ctx context.Context, m *D.Msg) (*D.Msg, error)
}

func (f *fakeResolver) LookupIP(ctx context.Context, host string) ([]netip.Addr, error) {
	return nil, ErrIPNotFound
}

func (f *fakeResolver) LookupIPv4(ctx context.Context, host string) ([]netip.Addr, error) {
	return nil, ErrIPNotFound
}

func (f *fakeResolver) LookupIPv6(ctx context.Context, host string) ([]netip.Addr, error) {
	return nil, ErrIPNotFound
}

func (f *fakeResolver) ResolveECH(ctx context.Context, host string) ([]byte, error) {
	return nil, ErrIPNotFound
}

func (f *fakeResolver) ExchangeContext(ctx context.Context, m *D.Msg) (*D.Msg, error) {
	return f.exchange(ctx, m)
}

func (f *fakeResolver) Invalid() bool    { return true }
func (f *fakeResolver) ClearCache()      {}
func (f *fakeResolver) ResetConnection() {}

type fakeService struct {
	serve func(ctx context.Context, msg *D.Msg) (*D.Msg, error)
}

func (f *fakeService) ServeMsg(ctx context.Context, msg *D.Msg) (*D.Msg, error) {
	return f.serve(ctx, msg)
}

func swapGlobals(t *testing.T, service Service, system Resolver) {
	t.Helper()
	oldService, oldSystem := DefaultService, SystemResolver
	DefaultService, SystemResolver = service, system
	t.Cleanup(func() {
		DefaultService, SystemResolver = oldService, oldSystem
	})
}

func answerMsg(req *D.Msg, ip string) *D.Msg {
	resp := new(D.Msg)
	resp.SetReply(req)
	resp.Answer = append(resp.Answer, &D.A{
		Hdr: D.RR_Header{Name: req.Question[0].Name, Rrtype: D.TypeA, Class: D.ClassINET, Ttl: 60},
		A:   netip.MustParseAddr(ip).AsSlice(),
	})
	return resp
}

// With dns.enable: false DefaultService is nil, but TUN dns-hijack still
// delivers client queries to ServeMsg. They must be forwarded to the
// system resolver instead of failing with SERVFAIL.
func TestServeMsgFallsBackToSystemResolver(t *testing.T) {
	swapGlobals(t, nil, &fakeResolver{
		exchange: func(ctx context.Context, m *D.Msg) (*D.Msg, error) {
			return answerMsg(m, "192.0.2.1"), nil
		},
	})

	req := new(D.Msg)
	req.SetQuestion("example.com.", D.TypeA)

	resp, err := ServeMsg(context.Background(), req)
	if err != nil {
		t.Fatalf("ServeMsg returned error: %v", err)
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("expected one answer, got %v", resp.Answer)
	}
	if got := resp.Answer[0].(*D.A).A.String(); got != "192.0.2.1" {
		t.Fatalf("expected system resolver answer 192.0.2.1, got %s", got)
	}
}

func TestServeMsgPrefersDefaultService(t *testing.T) {
	swapGlobals(t,
		&fakeService{serve: func(ctx context.Context, msg *D.Msg) (*D.Msg, error) {
			return answerMsg(msg, "192.0.2.2"), nil
		}},
		&fakeResolver{exchange: func(ctx context.Context, m *D.Msg) (*D.Msg, error) {
			t.Fatal("system resolver must not be used when DefaultService is set")
			return nil, nil
		}},
	)

	req := new(D.Msg)
	req.SetQuestion("example.com.", D.TypeA)

	resp, err := ServeMsg(context.Background(), req)
	if err != nil {
		t.Fatalf("ServeMsg returned error: %v", err)
	}
	if got := resp.Answer[0].(*D.A).A.String(); got != "192.0.2.2" {
		t.Fatalf("expected DefaultService answer 192.0.2.2, got %s", got)
	}
}

func TestServeMsgWithoutAnyResolver(t *testing.T) {
	swapGlobals(t, nil, nil)

	req := new(D.Msg)
	req.SetQuestion("example.com.", D.TypeA)

	if _, err := ServeMsg(context.Background(), req); !errors.Is(err, ErrIPNotFound) {
		t.Fatalf("expected ErrIPNotFound, got %v", err)
	}
}
