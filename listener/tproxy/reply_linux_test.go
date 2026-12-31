//go:build linux

package tproxy

import (
	"errors"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/nat"
	C "github.com/metacubex/mihomo/constant"
)

type replyTunnel struct {
	C.Tunnel
	table C.NatTable
}

func (r replyTunnel) NatTable() C.NatTable { return r.table }

// A local resolver can own the exact destination. Keeping it bound without
// SO_REUSEADDR makes a competing bind fail deterministically.
func TestReplyLeavesLocalListenerAlone(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "::1"} {
		t.Run(ip, func(t *testing.T) {
			listen := func() *net.UDPConn {
				c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(ip)})
				if errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.EADDRNOTAVAIL) {
					t.Skip(err)
				}
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { c.Close() })
				return c
			}
			resolver, client, other := listen(), listen(), listen()
			dst := resolver.LocalAddr().(*net.UDPAddr)
			src := client.LocalAddr().(*net.UDPAddr).AddrPort()
			table := nat.New()
			table.GetOrCreate(src.String(), func() C.PacketSender { return nil })
			defer table.RangeForLocalConn(src.String(), func(_ string, c *net.UDPConn) bool {
				c.Close()
				return true
			})
			p := packet{lAddr: src, tunnel: replyTunnel{table: table}}
			check := func(c *net.UDPConn, from netip.AddrPort, want string) {
				t.Helper()
				c.SetReadDeadline(time.Now().Add(time.Second))
				var b [32]byte
				n, addr, err := c.ReadFromUDPAddrPort(b[:])
				if err != nil || addr != from || string(b[:n]) != want {
					t.Fatalf("received %q from %v (%v), want %q from %v", b[:n], addr, err, want, from)
				}
			}
			remote := netip.MustParseAddr("192.0.2.1")
			if src.Addr().Is6() {
				remote = netip.MustParseAddr("2001:db8::1")
			}
			for _, from := range []*net.UDPAddr{dst, dst, net.UDPAddrFromAddrPort(netip.AddrPortFrom(remote, dst.AddrPort().Port()))} {
				_, err := p.WriteBack([]byte("reply"), from)
				if errors.Is(err, syscall.EPERM) {
					t.Skip("transparent UDP requires CAP_NET_RAW or CAP_NET_ADMIN")
				}
				if err != nil {
					t.Fatal(err)
				}
				check(client, from.AddrPort(), "reply")
				if _, err := other.WriteToUDP([]byte("query"), dst); err != nil {
					t.Fatal(err)
				}
				check(resolver, other.LocalAddr().(*net.UDPAddr).AddrPort(), "query")
			}
		})
	}
}
