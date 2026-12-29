package outboundgroup

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"

	"github.com/stretchr/testify/require"
)

// testAdapter dials the local test server, or fails when dead is set.
type testAdapter struct {
	C.ProxyAdapter
	name string
	addr string
	dead bool
}

func (a *testAdapter) Name() string { return a.name }

func (a *testAdapter) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	if a.dead {
		return nil, net.ErrClosed
	}
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", a.addr)
	if err != nil {
		return nil, err
	}
	return outbound.NewConn(c, a), nil
}

// Nodes that were only tested against a different URL have no delay for the
// group's test URL, yet their alive flag still reflects the failure. The group
// must not stay on (or fall back to) a dead node while an alive one exists.
func TestURLTestAvoidsDeadNodeWithoutDelay(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	proxies := []C.Proxy{}
	for _, n := range []string{"a", "b", "c"} {
		ta := &testAdapter{ProxyAdapter: outbound.NewDirect(), name: n, addr: srv.Listener.Addr().String(), dead: n == "a"}
		proxies = append(proxies, adapter.NewProxy(ta))
	}
	for _, p := range proxies {
		_, _ = p.URLTest(context.Background(), "http://example.com/other", utils.IntRanges[uint16]{})
	}

	ut, err := NewURLTest(GroupCommonOption{Name: "g", URL: "http://example.com/generate_204"}, URLTestOption{Tolerance: 20}, proxies[0], nil)
	require.NoError(t, err)
	ut.providerProxies = proxies
	ut.fastNode = proxies[0]

	require.NotEqual(t, "a", ut.fast(false).Name())
}
