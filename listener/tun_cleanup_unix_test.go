//go:build unix

package listener

import (
	"errors"
	"net/netip"
	"os"
	"testing"

	C "github.com/metacubex/mihomo/constant"
	_ "github.com/metacubex/mihomo/dns"
	LC "github.com/metacubex/mihomo/listener/config"
	"github.com/metacubex/mihomo/tunnel"

	tun "github.com/metacubex/sing-tun"
	"golang.org/x/sys/unix"
)

func newNonBlockPipeFD(t *testing.T) (int, *os.File) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	fd, err := unix.Dup(int(r.Fd()))
	_ = r.Close()
	if err != nil {
		_ = w.Close()
		t.Fatalf("unix.Dup: %v", err)
	}
	unix.CloseOnExec(fd)
	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		_ = w.Close()
		t.Fatalf("unix.SetNonblock: %v", err)
	}
	t.Cleanup(func() {
		_ = w.Close()
	})
	return fd, w
}

func TestCleanupResetsLastTunConfAndAllowsSameFDReconnect(t *testing.T) {
	t.Cleanup(func() {
		ReCreateTun(LC.Tun{Enable: false}, tunnel.Tunnel)
		Cleanup()
	})
	Cleanup()

	fd1, _ := newNonBlockPipeFD(t)
	cfg := LC.Tun{
		Enable:              true,
		Device:              "utun97",
		Stack:               C.TunSystem,
		AutoRoute:           false,
		AutoDetectInterface: false,
		DNSMode:             tun.DNSModeDisabled,
		RecvMsgX:            false,
		SendMsgX:            false,
		Inet4Address:        []netip.Prefix{netip.MustParsePrefix("127.0.0.1/30")},
		FileDescriptor:      fd1,
	}

	// 1. Initial start creates a live TUN listener.
	ReCreateTun(cfg, tunnel.Tunnel)
	if tunLister == nil {
		t.Fatalf("expected initial ReCreateTun to establish a live TUN listener")
	}
	firstListener := tunLister
	if !GetTunConf().Enable {
		t.Fatalf("expected GetTunConf().Enable == true while TUN listener is active")
	}

	// 2. Normal reload with identical config must keep the active listener without recreating it.
	ReCreateTun(cfg, tunnel.Tunnel)
	if tunLister != firstListener {
		t.Fatalf("normal reload with identical TUN config unexpectedly recreated active TUN listener")
	}

	// 3. Shutdown / Cleanup must tear down the listener AND clear stale LastTunConf.
	Cleanup()
	if tunLister != nil {
		t.Fatalf("expected tunLister == nil after Cleanup()")
	}
	if _, err := unix.FcntlInt(uintptr(fd1), unix.F_GETFD, 0); !errors.Is(err, unix.EBADF) {
		t.Fatalf("expected Cleanup() to close fd %d (EBADF), got err=%v", fd1, err)
	}
	if LastTunConf.Enable {
		t.Errorf("expected LastTunConf.Enable == false after Cleanup(), got true")
	}
	if GetTunConf().Enable {
		t.Errorf("expected GetTunConf().Enable == false after Cleanup(), got true")
	}

	// 4. Reconnect in the same process reusing the exact same OS FD number and config.
	r2, w2, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe (reconnect): %v", err)
	}
	// Relocate both pipe ends above fd1 first so neither r2 nor w2 occupies fd1.
	tmpR, err := unix.FcntlInt(uintptr(r2.Fd()), unix.F_DUPFD_CLOEXEC, fd1+1)
	if err != nil {
		_ = r2.Close()
		_ = w2.Close()
		t.Fatalf("F_DUPFD_CLOEXEC(r2): %v", err)
	}
	tmpW, err := unix.FcntlInt(uintptr(w2.Fd()), unix.F_DUPFD_CLOEXEC, fd1+1)
	_ = r2.Close()
	_ = w2.Close()
	if err != nil {
		_ = unix.Close(tmpR)
		t.Fatalf("F_DUPFD_CLOEXEC(w2): %v", err)
	}
	t.Cleanup(func() {
		_ = unix.Close(tmpW)
	})
	reusedFD, err := unix.FcntlInt(uintptr(tmpR), unix.F_DUPFD_CLOEXEC, fd1)
	_ = unix.Close(tmpR)
	if err != nil {
		t.Fatalf("F_DUPFD_CLOEXEC(min=%d): %v", fd1, err)
	}
	if reusedFD != fd1 {
		_ = unix.Close(reusedFD)
		t.Fatalf("expected to reuse closed fd %d via F_DUPFD_CLOEXEC, got %d", fd1, reusedFD)
	}
	if err := unix.SetNonblock(reusedFD, true); err != nil {
		_ = unix.Close(reusedFD)
		t.Fatalf("unix.SetNonblock (reconnect): %v", err)
	}

	ReCreateTun(cfg, tunnel.Tunnel)
	if tunLister == nil {
		_ = unix.Close(fd1)
		t.Fatalf("expected ReCreateTun after Cleanup() with reused fd %d to create a new TUN listener, got nil (skipped due to stale LastTunConf)", fd1)
	}
	if tunLister == firstListener {
		t.Fatalf("expected a new TUN listener instance after Cleanup()")
	}
	if !GetTunConf().Enable {
		t.Fatalf("expected GetTunConf().Enable == true after reconnect")
	}

	Cleanup()
	if tunLister != nil {
		t.Fatalf("expected tunLister == nil after final Cleanup()")
	}
	if _, err := unix.FcntlInt(uintptr(fd1), unix.F_GETFD, 0); !errors.Is(err, unix.EBADF) {
		t.Fatalf("expected final Cleanup() to close reused fd %d (EBADF), got err=%v", fd1, err)
	}
}
