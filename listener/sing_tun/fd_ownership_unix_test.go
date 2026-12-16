//go:build unix

package sing_tun

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"runtime"
	"testing"

	C "github.com/metacubex/mihomo/constant"
	_ "github.com/metacubex/mihomo/dns"
	LC "github.com/metacubex/mihomo/listener/config"
	"github.com/metacubex/mihomo/tunnel"

	tun "github.com/metacubex/sing-tun"
	"golang.org/x/sys/unix"
)

func newPipeBackedTunFD(t *testing.T) (int, *os.File) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	dupFD, err := unix.Dup(int(r.Fd()))
	_ = r.Close()
	if err != nil {
		_ = w.Close()
		t.Fatalf("unix.Dup: %v", err)
	}
	unix.CloseOnExec(dupFD)
	if err := unix.SetNonblock(dupFD, true); err != nil {
		_ = unix.Close(dupFD)
		_ = w.Close()
		t.Fatalf("unix.SetNonblock: %v", err)
	}
	t.Cleanup(func() {
		_ = w.Close()
	})
	return dupFD, w
}

func isFDOpen(fd int) bool {
	_, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	return err == nil
}

func assertFDClosed(t *testing.T, fd int, label string) {
	t.Helper()
	_, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	if !errors.Is(err, unix.EBADF) {
		_ = unix.Close(fd)
		t.Fatalf("%s: expected fd %d to be closed (EBADF), got err=%v", label, fd, err)
	}
}

func baseSuppliedFDOptions(fd int) LC.Tun {
	return LC.Tun{
		Enable:              true,
		Device:              "utun99",
		Stack:               C.TunSystem,
		AutoRoute:           false,
		AutoDetectInterface: false,
		DNSMode:             tun.DNSModeDisabled,
		RecvMsgX:            false,
		SendMsgX:            false,
		Inet4Address:        []netip.Prefix{netip.MustParsePrefix("127.0.0.1/30")},
		FileDescriptor:      fd,
	}
}

func TestNewClosesSuppliedFDOnEarlyValidationError(t *testing.T) {
	fd, _ := newPipeBackedTunFD(t)

	opts := baseSuppliedFDOptions(fd)
	opts.DNSHijack = []string{"not-a-valid-addr"}

	l, err := New(opts, tunnel.Tunnel)
	if err == nil {
		if l != nil {
			_ = l.Close()
		}
		t.Fatalf("expected validation error for invalid dns-hijack, got nil")
	}
	assertFDClosed(t, fd, "pre-tunNew validation failure")
}

func TestNewClosesSuppliedFDOnTunNewError(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("darwin-specific sing-tun configure() failure before os.NewFile")
	}
	fd, _ := newPipeBackedTunFD(t)

	opts := baseSuppliedFDOptions(fd)
	// On darwin, RecvMsgX triggers UTUN_OPT_MAX_PENDING_PACKETS inside
	// sing-tun configure() before os.NewFile wraps the descriptor.
	opts.RecvMsgX = true

	l, err := New(opts, tunnel.Tunnel)
	if err == nil {
		if l != nil {
			_ = l.Close()
		}
		t.Fatalf("expected tunNew configure error on non-utun fd with RecvMsgX, got nil")
	}
	assertFDClosed(t, fd, "tunNew failure")
}

func TestNewPostTransferErrorClosesFDExactlyOnce(t *testing.T) {
	fd, _ := newPipeBackedTunFD(t)

	opts := baseSuppliedFDOptions(fd)
	// Invalid stack causes tun.NewStack to fail AFTER tunNew has taken ownership.
	opts.Stack = C.TUNStack(99)

	l, err := New(opts, tunnel.Tunnel)
	if err == nil {
		if l != nil {
			_ = l.Close()
		}
		t.Fatalf("expected tun.NewStack error for invalid stack, got nil")
	}
	assertFDClosed(t, fd, "post-transfer stack failure")

	// Allocate a fresh loopback TCP listener and verify it stays healthy even
	// if it reuses the recently closed descriptor number.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen after post-transfer failure: %v", err)
	}
	defer ln.Close()
	conn, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatalf("net.Dial to listener after post-transfer failure: %v", err)
	}
	_ = conn.Close()
}

func TestNewSuccessReloadAndCloseManagesSuppliedFDOnce(t *testing.T) {
	fd, _ := newPipeBackedTunFD(t)

	opts := baseSuppliedFDOptions(fd)
	l, err := New(opts, tunnel.Tunnel)
	if err != nil {
		t.Fatalf("expected New with valid supplied fd to succeed, got: %v", err)
	}
	if !isFDOpen(fd) {
		_ = l.Close()
		t.Fatalf("expected supplied fd %d to remain open while listener is active", fd)
	}

	l.OnReload()
	if !isFDOpen(fd) {
		_ = l.Close()
		t.Fatalf("expected supplied fd %d to remain open after OnReload", fd)
	}

	if err := l.Close(); err != nil {
		t.Fatalf("first l.Close() failed: %v", err)
	}
	assertFDClosed(t, fd, "after l.Close()")

	// Open an unrelated socket that may recycle the closed FD number and verify
	// it remains open and usable.
	sockFD, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatalf("unix.Socket: %v", err)
	}
	defer unix.Close(sockFD)

	if !isFDOpen(sockFD) {
		t.Fatalf("expected newly allocated socket fd %d to remain open", sockFD)
	}
}
