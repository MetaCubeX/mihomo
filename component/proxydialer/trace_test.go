package proxydialer

import (
	"context"
	"encoding/json"
	"net/netip"
	"sync"
	"testing"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/tunnel/statistic"

	"github.com/stretchr/testify/require"
)

// traceTunnel resolves a group whose chosen member is known only after dialing.
type traceTunnel struct {
	C.Tunnel
	proxy C.Proxy
}

func (t traceTunnel) Proxies() map[string]C.Proxy {
	return map[string]C.Proxy{"group": t.proxy}
}

type traceProxy struct {
	C.Proxy
	inner []C.DialerHop
}

type traceConn struct{ C.Conn }

func (traceConn) Chains() C.Chain           { return C.Chain{"selected", "group"} }
func (traceConn) ProviderChains() C.Chain   { return C.Chain{"provider", ""} }
func (traceConn) RemoteDestination() string { return "192.0.2.1" }
func (traceConn) Close() error              { return nil }

func (p traceProxy) DialContext(_ context.Context, metadata *C.Metadata) (C.Conn, error) {
	metadata.DialerChains = p.inner
	return traceConn{}, nil
}

type tracePacketConn struct{ C.PacketConn }

func (tracePacketConn) Chains() C.Chain           { return C.Chain{"udp", "group"} }
func (tracePacketConn) ProviderChains() C.Chain   { return C.Chain{"provider", ""} }
func (tracePacketConn) RemoteDestination() string { return "192.0.2.1" }
func (tracePacketConn) Close() error              { return nil }

func (traceProxy) ListenPacketContext(context.Context, *C.Metadata) (C.PacketConn, error) {
	return tracePacketConn{}, nil
}

// TestDialerChains checks that a nested dial preserves the actual selected
// member, provider and inner tracker ID without changing the existing chains.
func TestDialerChains(t *testing.T) {
	entry := C.DialerHop{ID: "entry-id", Chains: C.Chain{"entry"}}
	dialer := NewByName("group", traceTunnel{proxy: traceProxy{inner: []C.DialerHop{entry}}})
	ctx, trace := WithTrace(context.Background(), "group")
	conn, err := dialer.DialContext(ctx, "tcp", "192.0.2.1:443")
	require.NoError(t, err)
	defer conn.Close()

	info := conn.(statistic.Tracker).Info()
	want := []C.DialerHop{entry, {
		ID:             info.UUID.String(),
		Chains:         C.Chain{"selected", "group"},
		ProviderChains: C.Chain{"provider", ""},
	}}
	require.Equal(t, want, trace.Chains(nil))

	// A reused transport can expose its original tracker without a new dial.
	_, reused := WithTrace(context.Background(), "group")
	require.Equal(t, want, reused.Chains(conn))
	require.Equal(t, []C.DialerHop{entry}, info.Metadata.DialerChains)
	require.Equal(t, want[1].Chains, info.Chain)

	before, err := json.Marshal(&C.Metadata{})
	require.NoError(t, err)
	require.NotContains(t, string(before), "dialerChains")
	after, err := json.Marshal(&C.Metadata{DialerChains: trace.Chains(nil)})
	require.NoError(t, err)
	require.Contains(t, string(after), `"dialerChains":[{"id":"entry-id"`)
}

// TestDialerUDPPath selects the data path even when a TCP control dial comes first.
func TestDialerUDPPath(t *testing.T) {
	dialer := NewByName("group", traceTunnel{proxy: traceProxy{}})
	target := netip.MustParseAddrPort("192.0.2.1:53")
	for _, bound := range []bool{false, true} {
		ctx, trace := WithTrace(context.Background(), "group")
		control, err := dialer.DialContext(ctx, "tcp", target.String())
		require.NoError(t, err)
		defer control.Close()
		if bound {
			conn, err := dialer.DialContext(ctx, "udp", target.String())
			require.NoError(t, err)
			defer conn.Close()
		} else {
			pc, err := dialer.ListenPacket(ctx, "udp", "", target)
			require.NoError(t, err)
			defer pc.Close()
		}
		hops := trace.Chains(nil)
		require.Len(t, hops, 1)
		require.Equal(t, C.Chain{"udp", "group"}, hops[0].Chains)
		require.Equal(t, C.UDP, statistic.DefaultManager.Get(hops[0].ID).Info().Metadata.NetWork)
	}
}

// TestTraceIsolation rejects unrelated, missing and ambiguous results instead of
// guessing a route from the current group selection.
func TestTraceIsolation(t *testing.T) {
	root := context.Background()
	ctx, disabled := WithTrace(root, "")
	require.Nil(t, disabled)
	require.Equal(t, root, ctx)

	dialer := NewByName("group", traceTunnel{proxy: traceProxy{}})
	ctx, outer := WithTrace(root, "unrelated")
	conn, err := dialer.DialContext(ctx, "tcp", "192.0.2.1:443")
	require.NoError(t, err)
	defer conn.Close()
	require.Empty(t, outer.Chains(conn))

	ctx, trace := WithTrace(ctx, "group")
	_, err = dialer.DialContext(ctx, "tcp", "bad address")
	require.Error(t, err)
	require.Empty(t, trace.Chains(nil))
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := dialer.DialContext(ctx, "tcp", "192.0.2.1:443")
			if err != nil {
				t.Error(err)
				return
			}
			c.Close()
		}()
	}
	wg.Wait()
	require.Empty(t, trace.Chains(nil))
	require.Empty(t, outer.Chains(conn))
}
