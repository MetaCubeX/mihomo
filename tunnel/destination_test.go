package tunnel_test

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/adapter/outboundgroup"
	"github.com/metacubex/mihomo/adapter/provider"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	R "github.com/metacubex/mihomo/rules/common"
	"github.com/metacubex/mihomo/tunnel"
)

func TestDestinationMatchForwardsPayloadOnce(t *testing.T) {
	winnerReady := make(chan struct{})
	loserAccepted := make(chan struct{})
	winnerPayload, loserPayload := make(chan string, 1), make(chan string, 1)
	proxy := func(name string, serve func(net.Conn, *bufio.Reader)) C.Proxy {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
			reader := bufio.NewReader(conn)
			req, err := http.ReadRequest(reader)
			if err != nil || req.Method != "CONNECT" || req.Host != "example.test:443" {
				t.Error("outbound did not negotiate CONNECT for the destination")
				return
			}
			serve(conn, reader)
		}()
		addr := ln.Addr().(*net.TCPAddr)
		out, err := outbound.NewHttp(outbound.HttpOption{Name: name, Server: addr.IP.String(), Port: addr.Port})
		if err != nil {
			t.Fatal(err)
		}
		return adapter.NewProxy(out)
	}

	const payload = "application data"
	const reply = "reply"
	left := proxy("left", func(conn net.Conn, reader *bufio.Reader) {
		select {
		case <-loserAccepted:
		case <-time.After(3 * time.Second):
			t.Error("alternate CONNECT never reached proxy")
			return
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
		data := make([]byte, len(payload))
		n, _ := io.ReadFull(reader, data)
		winnerPayload <- string(data[:n])
		close(winnerReady)
		_, _ = io.WriteString(conn, reply)
	})
	right := proxy("right", func(conn net.Conn, reader *bufio.Reader) {
		close(loserAccepted)
		// The loser cannot win, but its connection is already established.
		select {
		case <-winnerReady:
		case <-time.After(3 * time.Second):
			t.Error("winning proxy did not receive payload")
			return
		}
		data, err := io.ReadAll(reader)
		if err != nil {
			t.Errorf("loser was not closed: %v", err)
		}
		loserPayload <- string(data)
	})
	proxies := map[string]C.Proxy{
		"left": left, "right": right, "COMPATIBLE": adapter.NewProxy(outbound.NewDirect()),
	}
	providers := map[string]P.ProxyProvider{}
	group, err := outboundgroup.ParseProxyGroup(map[string]any{
		"name": "Auto", "type": "fallback", "proxies": []string{"left", "right"},
		"destination-aware": true, "lazy": true,
	}, proxies, providers, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = providers["Auto"].(*provider.CompatibleProvider).Close() })
	proxies["Auto"] = adapter.NewProxy(group)
	oldProxies, oldProviders := tunnel.UpdateProxies(proxies, providers)
	defer tunnel.UpdateProxies(oldProxies, oldProviders)
	oldRules, oldSubRules, oldRuleProviders := tunnel.UpdateRules([]C.Rule{R.NewMatch("Auto")}, nil, nil)
	defer tunnel.UpdateRules(oldRules, oldSubRules, oldRuleProviders)
	tunnel.OnRunning()
	defer tunnel.OnSuspend()

	client, inbound := net.Pipe()
	defer client.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		tunnel.Tunnel.HandleTCPConn(inbound, &C.Metadata{NetWork: C.TCP, Type: C.SOCKS5, Host: "example.test", DstPort: 443})
	}()
	defer func() {
		_ = client.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("tunnel did not close")
		}
	}()
	_ = client.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := io.WriteString(client, payload); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(reply))
	if _, err := io.ReadFull(client, buf); err != nil || string(buf) != reply {
		t.Fatalf("reply = %q, error = %v", buf, err)
	}
	for _, check := range []struct {
		received <-chan string
		want     string
	}{{winnerPayload, payload}, {loserPayload, ""}} {
		select {
		case got := <-check.received:
			if got != check.want {
				t.Errorf("payload = %q, want %q", got, check.want)
			}
		case <-time.After(4 * time.Second):
			t.Fatal("proxy did not report its payload")
		}
	}
}
