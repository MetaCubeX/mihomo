//go:build unix

package listener

import (
	"errors"
	"net/netip"
	"os"
	"testing"

	C "github.com/metacubex/mihomo/constant"
	LC "github.com/metacubex/mihomo/listener/config"
	"github.com/metacubex/mihomo/tunnel"

	tun "github.com/metacubex/sing-tun"
	"golang.org/x/sys/unix"
)

func TestReCreateTunErrorClearsStaleFileDescriptorAndClosesSuppliedFD(t *testing.T) {
	t.Cleanup(func() {
		ReCreateTun(LC.Tun{Enable: false}, tunnel.Tunnel)
		LastTunConf = LC.Tun{}
	})
	ReCreateTun(LC.Tun{Enable: false}, tunnel.Tunnel)

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer w.Close()

	fd, err := unix.Dup(int(r.Fd()))
	_ = r.Close()
	if err != nil {
		t.Fatalf("unix.Dup: %v", err)
	}
	unix.CloseOnExec(fd)
	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		t.Fatalf("unix.SetNonblock: %v", err)
	}

	ReCreateTun(LC.Tun{
		Enable:              true,
		Device:              "utun98",
		Stack:               C.TunSystem,
		AutoRoute:           false,
		AutoDetectInterface: false,
		DNSMode:             tun.DNSModeDisabled,
		RecvMsgX:            false,
		SendMsgX:            false,
		Inet4Address:        []netip.Prefix{netip.MustParsePrefix("127.0.0.1/30")},
		DNSHijack:           []string{"invalid-hijack-addr"},
		FileDescriptor:      fd,
	}, tunnel.Tunnel)

	if _, fcntlErr := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); !errors.Is(fcntlErr, unix.EBADF) {
		_ = unix.Close(fd)
		t.Fatalf("expected failed ReCreateTun to close supplied fd %d (EBADF), got err=%v", fd, fcntlErr)
	}
	if LastTunConf.Enable {
		t.Fatalf("expected LastTunConf.Enable to be false after failed ReCreateTun")
	}
	if LastTunConf.FileDescriptor != 0 {
		t.Fatalf("expected LastTunConf.FileDescriptor to be cleared to 0 after failed ReCreateTun, got %d", LastTunConf.FileDescriptor)
	}
}
