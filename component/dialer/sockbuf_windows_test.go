//go:build windows

package dialer

import (
	"context"
	"net"
	"syscall"
	"testing"
	"unsafe"
)

type fakeRawConn struct {
	called bool
	fd     uintptr
}

func (f *fakeRawConn) Control(fn func(fd uintptr)) error {
	f.called = true
	if fn != nil {
		fn(f.fd)
	}
	return nil
}

func (f *fakeRawConn) Read(func(fd uintptr) bool) error  { return nil }
func (f *fakeRawConn) Write(func(fd uintptr) bool) error { return nil }

func getSockoptIntWin(h syscall.Handle, level, opt int) (int, error) {
	var val int32
	l := int32(unsafe.Sizeof(val))
	err := syscall.Getsockopt(h, int32(level), int32(opt), (*byte)(unsafe.Pointer(&val)), &l)
	return int(val), err
}

func TestTCPSocketBufferZeroIsNoOp(t *testing.T) {
	resetSocketBufferState(t)
	SetTcpReceiveBuffer(0)
	SetTcpSendBuffer(0)

	d := &net.Dialer{}
	setTCPSocketBufferToDialer(d)
	if d.ControlContext != nil || d.Control != nil {
		t.Fatalf("expected no control hook when both buffer sizes are 0")
	}
}

func TestTCPSocketBufferSkipsLoopbackAndUDP(t *testing.T) {
	resetSocketBufferState(t)
	SetTcpReceiveBuffer(131072)
	SetTcpSendBuffer(131072)

	d := &net.Dialer{}
	setTCPSocketBufferToDialer(d)
	if d.ControlContext == nil {
		t.Fatalf("expected ControlContext to be installed")
	}

	cases := []struct {
		network string
		address string
	}{
		{"tcp4", "127.0.0.1:443"},
		{"tcp6", "[::1]:443"},
		{"udp4", "1.1.1.1:443"},
		{"udp6", "[2606:4700:4700::1111]:443"},
	}
	for _, tc := range cases {
		raw := &fakeRawConn{}
		if err := d.ControlContext(context.Background(), tc.network, tc.address, raw); err != nil {
			t.Fatalf("unexpected error for %s %s: %v", tc.network, tc.address, err)
		}
		if raw.called {
			t.Fatalf("expected Control not to be invoked for %s %s", tc.network, tc.address)
		}
	}
}

func TestTCPSocketBufferAppliedOnNonLoopbackTCP(t *testing.T) {
	resetSocketBufferState(t)
	const want = 4 * 1024 * 1024
	SetTcpReceiveBuffer(want)
	SetTcpSendBuffer(want)

	d := &net.Dialer{}
	setTCPSocketBufferToDialer(d)

	h, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, syscall.IPPROTO_TCP)
	if err != nil {
		t.Fatalf("socket() failed: %v", err)
	}
	defer syscall.Closesocket(h)

	raw := &fakeRawConn{fd: uintptr(h)}
	if err := d.ControlContext(context.Background(), "tcp4", "192.0.2.1:443", raw); err != nil {
		t.Fatalf("ControlContext failed: %v", err)
	}
	if !raw.called {
		t.Fatalf("expected Control to be invoked for non-loopback tcp4")
	}

	gotRcv, err := getSockoptIntWin(h, syscall.SOL_SOCKET, syscall.SO_RCVBUF)
	if err != nil {
		t.Fatalf("getsockopt(SO_RCVBUF) failed: %v", err)
	}
	if gotRcv != want {
		t.Fatalf("SO_RCVBUF = %d, want %d", gotRcv, want)
	}

	gotSnd, err := getSockoptIntWin(h, syscall.SOL_SOCKET, syscall.SO_SNDBUF)
	if err != nil {
		t.Fatalf("getsockopt(SO_SNDBUF) failed: %v", err)
	}
	if gotSnd != want {
		t.Fatalf("SO_SNDBUF = %d, want %d", gotSnd, want)
	}
}
