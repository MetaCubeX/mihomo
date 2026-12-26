//go:build !windows

package dialer

import (
	"net"
	"testing"
)

func TestTCPSocketBufferNoOpOnNonWindows(t *testing.T) {
	resetSocketBufferState(t)
	SetTcpReceiveBuffer(4 * 1024 * 1024)
	SetTcpSendBuffer(2 * 1024 * 1024)

	d := &net.Dialer{}
	setTCPSocketBufferToDialer(d)
	if d.ControlContext != nil || d.Control != nil {
		t.Fatalf("expected no control hook on non-Windows platforms")
	}
}
