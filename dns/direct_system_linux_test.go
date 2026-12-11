//go:build linux && !android

package dns

import (
	"context"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"

	"github.com/metacubex/mihomo/component/dialer"
	"golang.org/x/sys/unix"
)

func TestLinuxSystemSnapshot(t *testing.T) {
	if os.Getenv("MIHOMO_TEST_SYSTEM_DNS") != "1" {
		t.Skip("opt-in live network configuration test")
	}
	s, err := readSystemDNSSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if s.defaultInterface == "" || len(s.resolvers) == 0 || s.key == "" {
		t.Fatalf("incomplete system configuration: %+v", s)
	}
	t.Logf("system DNS interface=%s routes=%+v", s.defaultInterface, s.resolvers)
}

func TestLinuxDNSBindingIncludesBypassMark(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("SO_MARK verification requires root or CAP_NET_ADMIN")
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addresses, _ := iface.Addrs()
		for _, address := range addresses {
			p, err := netip.ParsePrefix(address.String())
			if err != nil || !p.Addr().Is4() {
				continue
			}
			listener, err := net.ListenPacket("udp4", net.JoinHostPort(p.Addr().String(), "0"))
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			before := dialer.DefaultRoutingMark.Swap(0x2024)
			defer dialer.DefaultRoutingMark.Store(before)
			conn, err := dialSystemDNS(context.Background(), "udp4", listener.LocalAddr().String(), iface.Name)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			raw, err := conn.(syscall.Conn).SyscallConn()
			if err != nil {
				t.Fatal(err)
			}
			var mark int
			var bound string
			var sockErr error
			err = raw.Control(func(fd uintptr) {
				mark, sockErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK)
				if sockErr == nil {
					bound, sockErr = unix.GetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE)
				}
			})
			if err != nil || sockErr != nil || mark != 0x2024 || bound != iface.Name {
				t.Fatalf("mark=%x interface=%q errors=%v/%v", mark, bound, err, sockErr)
			}
			return
		}
	}
	t.Skip("no non-loopback IPv4 interface")
}
