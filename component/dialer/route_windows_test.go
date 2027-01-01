package dialer

import (
	"net"
	"net/netip"
	"testing"
	"unsafe"
)

func TestCheckTunRoute(t *testing.T) {
	saved := recoverRoute
	recoverRoute = nil
	defer func() { recoverRoute = saved }()
	const uplink, tun = 7, 9
	dst := netip.MustParseAddr("192.0.2.1")
	unexpected := func(int, [4]byte) int { t.Fatal("unexpected route lookup"); return 0 }
	if err := checkTunRoute(uplink, dst, unexpected); err != nil {
		t.Fatal(err)
	}
	release := RegisterTunInterface(tun)
	defer release()
	for _, addr := range []netip.Addr{{}, netip.IPv4Unspecified(), netip.MustParseAddr("::1"), netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("224.0.0.1")} {
		if err := checkTunRoute(uplink, addr, unexpected); err != nil {
			t.Fatal(err)
		}
	}
	for _, route := range []int{uplink, 0, 11, tun, uplink} {
		err := checkTunRoute(uplink, netip.MustParseAddr("::ffff:192.0.2.1"), func(index int, ip [4]byte) int {
			if index != uplink || ip != dst.As4() {
				t.Fatal("wrong route query")
			}
			return route
		})
		if (err != nil) != (route == tun) {
			t.Fatalf("route %d: %v", route, err)
		}
	}
	release2 := RegisterTunInterface(tun)
	defer release2()
	release()
	release()
	if checkTunRoute(uplink, dst, func(int, [4]byte) int { return tun }) == nil {
		t.Fatal("lost active registration")
	}
	release2()
	if err := checkTunRoute(uplink, dst, unexpected); err != nil {
		t.Fatal(err)
	}
}

func TestBestRoute4(t *testing.T) {
	if unsafe.Sizeof(forwardRow{}) != 104 || unsafe.Offsetof(forwardRow{}.index) != 8 {
		t.Fatal("invalid MIB_IPFORWARD_ROW2 layout")
	}
	nic, err := net.InterfaceByName("Loopback Pseudo-Interface 1")
	if err != nil {
		t.Skip("no default loopback adapter")
	}
	if got := bestRoute4(nic.Index, [4]byte{127, 0, 0, 1}); got != nic.Index {
		t.Fatalf("loopback route = %d, want %d", got, nic.Index)
	}
}
