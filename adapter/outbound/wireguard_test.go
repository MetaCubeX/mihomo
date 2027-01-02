package outbound

import (
	"context"
	"net/netip"
	"testing"

	"github.com/metacubex/mipstack"
)

func TestNewMipstackConfigLowMemoryBounds(t *testing.T) {
	prefixes := []netip.Prefix{netip.MustParsePrefix("198.51.100.2/24")}
	opt := IPStackOption{Mode: ipStackMips, CongestionController: mipstack.CongestionControlBBR}

	std := newMipstackConfig(opt, prefixes, 1280, false)
	if std.TCP.ReceiveBuffer != 0 || std.TCP.MaximumReceiveBuffer != 0 ||
		std.TCP.SendBuffer != 0 || std.TCP.MaximumSendBuffer != 0 || std.UDP.ReceiveBuffer != 0 {
		t.Fatalf("standard config modified buffer defaults: TCP=%+v UDP=%+v", std.TCP, std.UDP)
	}
	if std.TCP.CongestionControl != mipstack.CongestionControlBBR || !std.TCP.KeepAlive {
		t.Fatalf("standard config lost TCP defaults: %+v", std.TCP)
	}

	low := newMipstackConfig(opt, prefixes, 1280, true)
	if low.TCP.ReceiveBuffer != lowMemoryIPStackTCPBuffer ||
		low.TCP.MaximumReceiveBuffer != lowMemoryIPStackTCPMaxBuffer ||
		low.TCP.SendBuffer != lowMemoryIPStackTCPBuffer ||
		low.TCP.MaximumSendBuffer != lowMemoryIPStackTCPMaxBuffer ||
		low.UDP.ReceiveBuffer != lowMemoryIPStackUDPBuffer {
		t.Fatalf("unexpected low-memory buffer bounds: TCP=%+v UDP=%+v", low.TCP, low.UDP)
	}

	stack, err := mipstack.New(low)
	if err != nil {
		t.Fatal(err)
	}
	if err = stack.Start(); err != nil {
		t.Fatal(err)
	}
	defer stack.Close()

	pc, err := stack.ListenUDP(context.Background(), "udp4", netip.MustParseAddrPort("198.51.100.2:0"))
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	if got := pc.(*mipstack.UDPConn).Info().ReceiveQueueCapacity; got != lowMemoryIPStackUDPBuffer {
		t.Fatalf("UDP receive queue capacity = %d, want %d", got, lowMemoryIPStackUDPBuffer)
	}
}
