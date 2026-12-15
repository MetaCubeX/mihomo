package outboundgroup

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/adapter/provider"
	"github.com/metacubex/mihomo/component/ca"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
)

type tlsDestinationProxy struct {
	destinationTestProxy
	kind C.AdapterType
}

func (p *tlsDestinationProxy) Type() C.AdapterType     { return p.kind }
func (p *tlsDestinationProxy) Adapter() C.ProxyAdapter { return p }

func TestDestinationProxyOnlyTLS(t *testing.T) {
	for _, kind := range []C.AdapterType{C.Hysteria2, C.Vless, C.Vmess} {
		t.Run(kind.String(), func(t *testing.T) {
			a := &tlsDestinationProxy{kind: kind}
			a.name = "a"
			b := &tlsDestinationProxy{kind: kind}
			b.name = "b"
			direct := &tlsDestinationProxy{kind: C.Direct}
			direct.name = "DIRECT"
			reject := &tlsDestinationProxy{kind: C.Reject}
			reject.name = "REJECT"
			set := map[string]C.Proxy{"a": a, "b": b, "DIRECT": direct, "REJECT": reject}
			parse := func(candidates []string, options map[string]any) (*Fallback, error) {
				cfg := map[string]any{"name": "adaptive", "type": "fallback", "proxies": candidates,
					"destination-aware": true, "destination-tls-probe": true}
				for key, value := range options {
					cfg[key] = value
				}
				providers := map[string]P.ProxyProvider{}
				g, err := ParseProxyGroup(cfg, set, providers, nil, nil)
				if p, ok := providers["adaptive"].(*provider.CompatibleProvider); ok {
					t.Cleanup(func() { _ = p.Close() })
				}
				if err != nil {
					return nil, err
				}
				return g.(*Fallback), nil
			}
			if _, err := parse([]string{"a", "DIRECT"}, nil); err == nil {
				t.Fatal("DIRECT accepted")
			}
			if _, err := parse([]string{"a", "b"}, map[string]any{"empty-fallback": "DIRECT"}); err == nil {
				t.Fatal("direct empty fallback accepted")
			}
			if _, err := parse([]string{"a", "b"}, map[string]any{"destination-tls-probe": false}); err == nil {
				t.Fatal("extended proxy accepted without opt-in")
			}
			a.info = C.ProxyInfo{DialerProxy: "chain"}
			if _, err := parse([]string{"a", "b"}, nil); err == nil {
				t.Fatal("chain accepted")
			}
			if kind != C.Hysteria2 {
				a.info = C.ProxyInfo{ProbeNetwork: "grpc"}
				if _, err := parse([]string{"a", "b"}, nil); err == nil {
					t.Fatal("unverified transport accepted")
				}
			}
			a.info = C.ProxyInfo{}
			f, err := parse([]string{"a", "b"}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if f.EmptyFallback().Name() != "REJECT" {
				t.Fatal("a failed empty group would not reject")
			}
			a.dial = func(context.Context, *C.Metadata) (C.Conn, error) { return nil, errors.New("unavailable") }
			server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("probe sent HTTP data") }))
			defer server.Close()
			if err := ca.AddCertificate(string(server.Certificate().Raw)); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(ca.ResetCertificate)
			b.dial = func(ctx context.Context, _ *C.Metadata) (C.Conn, error) {
				c, err := (&net.Dialer{}).DialContext(ctx, "tcp", server.Listener.Addr().String())
				if err != nil {
					return nil, err
				}
				return outbound.NewConn(c, b), nil
			}
			ctx := context.Background()
			for _, m := range []*C.Metadata{
				{Host: "example.com", DstPort: 80},
				{Host: "127.0.0.1", DstPort: 443},
				{Host: "example.com", DstPort: 443, NetWork: C.UDP},
			} {
				if c := f.DialDestination(ctx, m); c != nil {
					_ = c.Close()
					t.Fatalf("probed ineligible target: %v", m)
				}
			}
			if b.calls.Load() != 0 {
				t.Fatal("opened connection for ineligible traffic")
			}
			if c := f.DialDestination(ctx, &C.Metadata{Host: "wrong.invalid", DstPort: 443}); c != nil {
				_ = c.Close()
				t.Fatal("bad certificate accepted")
			}
			before := b.calls.Load()
			m := &C.Metadata{Host: "example.com", DstPort: 443}
			for i := 0; i < 2; i++ {
				c := f.DialDestination(ctx, m)
				if c == nil {
					t.Fatal("no working proxy")
				}
				_ = c.Close()
				if c.Chains().String() != "adaptive[b]" || b.calls.Load() != before+int64(2+i) {
					t.Fatalf("chain %s, dials %d", c.Chains(), b.calls.Load()-before)
				}
			}
		})
	}
}
