package dialer

import (
	"math"
	"testing"
)

func resetSocketBufferState(t *testing.T) {
	t.Helper()
	prevRcv := GetTcpReceiveBuffer()
	prevSnd := GetTcpSendBuffer()
	t.Cleanup(func() {
		SetTcpReceiveBuffer(prevRcv)
		SetTcpSendBuffer(prevSnd)
	})
}

func TestTCPSocketBufferClampsBounds(t *testing.T) {
	resetSocketBufferState(t)
	SetTcpReceiveBuffer(-1024)
	SetTcpSendBuffer(-1)
	if got := GetTcpReceiveBuffer(); got != 0 {
		t.Fatalf("expected 0 for negative receive buffer, got %d", got)
	}
	if got := GetTcpSendBuffer(); got != 0 {
		t.Fatalf("expected 0 for negative send buffer, got %d", got)
	}
	if math.MaxInt > math.MaxInt32 {
		SetTcpReceiveBuffer(math.MaxInt)
		if got := GetTcpReceiveBuffer(); got != math.MaxInt32 {
			t.Fatalf("expected MaxInt32 clamp, got %d", got)
		}
	}
}
