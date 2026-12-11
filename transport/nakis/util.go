package nakis

import (
	"bufio"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"math"
	mrand "math/rand"
	"net"
	"os"
	"time"
)

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func minDur(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}

func maxDur(a, b time.Duration) time.Duration {
	if a > b {
		return a
	}
	return b
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func randIntN(n int) int {
	if n <= 0 {
		return 0
	}
	return mrand.Intn(n)
}

func randInt63n(n int64) int64 {
	if n <= 0 {
		return 0
	}
	return mrand.Int63n(n)
}

func randUint16() uint16 {
	var b [2]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint16(b[:])
}

func logUniform(lo, hi float64) int {
	return int(math.Exp(math.Log(lo) + mrand.Float64()*(math.Log(hi)-math.Log(lo))))
}

func isTimeout(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func isClosedErr(err error) bool {
	return errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrClosed)
}

func randBelow(n int) int {
	if n <= 1 {
		return 0
	}
	var b [4]byte
	_, _ = rand.Read(b[:])
	return int(binary.BigEndian.Uint32(b[:]) % uint32(n))
}

func sendWithPad(mc *Tunnel, payload []byte) error {
	wire := GetBuf(Headroom + len(payload))
	defer PutBuf(wire)
	copy(wire[Headroom:], payload)
	return mc.SendWirePad(wire, 4+randBelow(udpPadMax))
}

type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufConn) Read(p []byte) (int, error) { return b.r.Read(p) }
