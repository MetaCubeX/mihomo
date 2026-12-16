//go:build windows

package dialer

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"syscall"
)

func setTCPSocketBufferToDialer(d *net.Dialer) {
	rcvBuf := GetTcpReceiveBuffer()
	sndBuf := GetTcpSendBuffer()
	if rcvBuf <= 0 && sndBuf <= 0 {
		return
	}

	addControlToDialer(d, func(ctx context.Context, network, address string, c syscall.RawConn) error {
		if !strings.HasPrefix(network, "tcp") {
			return nil
		}
		if ap, err := netip.ParseAddrPort(address); err == nil && ap.Addr().IsLoopback() {
			return nil
		}
		_ = c.Control(func(fd uintptr) {
			handle := syscall.Handle(fd)
			if rcvBuf > 0 {
				_ = syscall.SetsockoptInt(handle, syscall.SOL_SOCKET, syscall.SO_RCVBUF, rcvBuf)
			}
			if sndBuf > 0 {
				_ = syscall.SetsockoptInt(handle, syscall.SOL_SOCKET, syscall.SO_SNDBUF, sndBuf)
			}
		})
		return nil
	})
}
