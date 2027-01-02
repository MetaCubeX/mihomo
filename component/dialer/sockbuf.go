package dialer

import (
	"math"

	"github.com/metacubex/mihomo/common/atomic"
)

var (
	tcpReceiveBuffer = atomic.NewInt32(0)
	tcpSendBuffer    = atomic.NewInt32(0)
)

func clampSocketBufferSize(size int) int32 {
	if size <= 0 {
		return 0
	}
	if size > math.MaxInt32 {
		return math.MaxInt32
	}
	return int32(size)
}

func SetTcpReceiveBuffer(size int) {
	tcpReceiveBuffer.Store(clampSocketBufferSize(size))
}

func GetTcpReceiveBuffer() int {
	return int(tcpReceiveBuffer.Load())
}

func SetTcpSendBuffer(size int) {
	tcpSendBuffer.Store(clampSocketBufferSize(size))
}

func GetTcpSendBuffer() int {
	return int(tcpSendBuffer.Load())
}
