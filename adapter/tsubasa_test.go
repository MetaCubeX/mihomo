//go:build !no_tsubasa

package adapter_test

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/common/convert"
	C "github.com/metacubex/mihomo/constant"

	"github.com/stretchr/testify/require"
)

func TestTsubasaParseProxy(t *testing.T) {
	nodes, err := convert.ConvertsV2Ray([]byte("tsubasa://test@[2001:db8::1]:15300?obfs=tls#Test"))
	require.NoError(t, err)
	require.Len(t, nodes, 1)
	nodes[0]["dialer-proxy"] = "upstream"
	proxy, err := adapter.ParseProxy(nodes[0], adapter.WithProviderName("provider"))
	require.NoError(t, err)
	defer proxy.Close()
	require.Equal(t, C.Tsubasa, proxy.Type())
	require.Equal(t, "[2001:db8::1]:15300", proxy.Addr())
	require.True(t, proxy.SupportUDP())
	require.Equal(t, "upstream", proxy.ProxyInfo().DialerProxy)
	require.Equal(t, "provider", proxy.ProxyInfo().ProviderName)
}

func TestTsubasaOptions(t *testing.T) {
	options := map[string]any{
		"name": "Test", "type": "tsubasa", "server": "127.0.0.1", "port": 15300,
		"password": "test", "transport": "udp", "paths": 16, "mtu": 65507, "udp": false,
	}
	proxy, err := adapter.ParseProxy(options)
	require.NoError(t, err)
	defer proxy.Close()
	require.False(t, proxy.SupportUDP())
	_, err = proxy.ListenPacketContext(context.Background(), &C.Metadata{})
	require.ErrorIs(t, err, C.ErrNotSupport)

	for _, tc := range []struct {
		key   string
		value any
	}{
		{"port", 0}, {"port", 65536}, {"server", " "}, {"password", ""},
		{"paths", 0}, {"paths", 17}, {"mtu", 1199}, {"mtu", 65508},
		{"transport", "tcp"}, {"obfs-prefix", "tls"}, {"obfs-prefix", "invalid"},
	} {
		old, exists := options[tc.key]
		options[tc.key] = tc.value
		_, err = adapter.ParseProxy(options)
		require.Error(t, err, "%s=%v", tc.key, tc.value)
		if exists {
			options[tc.key] = old
		} else {
			delete(options, tc.key)
		}
	}
}

type tsubasaDialCall struct {
	ctx              context.Context
	network, address string
}

type tsubasaDialer chan tsubasaDialCall

func (d tsubasaDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	select {
	case d <- tsubasaDialCall{ctx, network, address}:
	case <-ctx.Done():
	}
	<-ctx.Done()
	return nil, ctx.Err()
}

func (tsubasaDialer) ListenPacket(context.Context, string, string, netip.AddrPort) (net.PacketConn, error) {
	return nil, C.ErrNotSupport
}

func TestTsubasaHandshakeCancellation(t *testing.T) {
	dialer := make(tsubasaDialer)
	proxy, err := adapter.ParseProxy(map[string]any{
		"name": "Test", "type": "tsubasa", "server": "127.0.0.1", "port": 15300,
		"password": "test", "dialer-proxy": "upstream",
	}, adapter.WithDialerForAPI(dialer))
	require.NoError(t, err)
	defer proxy.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := proxy.DialContext(ctx, &C.Metadata{Host: "example.org", DstPort: 443})
		done <- err
	}()

	var call tsubasaDialCall
	select {
	case call = <-dialer:
		require.Equal(t, "udp", call.network)
		require.Equal(t, "127.0.0.1:15300", call.address)
	case err := <-done:
		t.Fatalf("dial failed before reaching API dialer: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("API dialer was not called")
	}
	cancel()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(time.Second):
		t.Fatal("dial did not return after cancellation")
	}
	// 请求取消不应中止共享握手，关闭代理时才回收正在拨号的连接。
	require.NoError(t, call.ctx.Err())
	require.NoError(t, proxy.Close())
	require.ErrorIs(t, call.ctx.Err(), context.Canceled)
	_, err = proxy.DialContext(context.Background(), &C.Metadata{})
	require.ErrorIs(t, err, net.ErrClosed)
}
