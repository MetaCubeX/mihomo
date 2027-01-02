package sing_tun

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/sing/common/buf"
)

type fakeDirectRouteDestination struct {
	written int
	err     error
	closed  bool
}

func (f *fakeDirectRouteDestination) WritePacket(packet *buf.Buffer) error {
	defer packet.Release()
	if f.err != nil {
		return f.err
	}
	f.written++
	return nil
}

func (f *fakeDirectRouteDestination) Close() error {
	f.closed = true
	return nil
}

func (f *fakeDirectRouteDestination) IsClosed() bool {
	return f.closed
}

func makeIPv4EchoPacket(src, dst netip.Addr, ident, seq uint16, payload []byte) *buf.Buffer {
	totalLen := 20 + 8 + len(payload)
	b := buf.NewSize(totalLen)
	raw := b.Extend(totalLen)
	raw[0] = 0x45
	binary.BigEndian.PutUint16(raw[2:4], uint16(totalLen))
	raw[8] = 64
	raw[9] = 1
	s := src.As4()
	d := dst.As4()
	copy(raw[12:16], s[:])
	copy(raw[16:20], d[:])
	raw[20] = 8 // Echo Request
	raw[21] = 0
	binary.BigEndian.PutUint16(raw[24:26], ident)
	binary.BigEndian.PutUint16(raw[26:28], seq)
	copy(raw[28:], payload)
	return b
}

func makeIPv6EchoPacket(src, dst netip.Addr, ident, seq uint16, payload []byte) *buf.Buffer {
	icmpLen := 8 + len(payload)
	totalLen := 40 + icmpLen
	b := buf.NewSize(totalLen)
	raw := b.Extend(totalLen)
	raw[0] = 0x60
	binary.BigEndian.PutUint16(raw[4:6], uint16(icmpLen))
	raw[6] = 58 // ICMPv6
	raw[7] = 64
	s := src.As16()
	d := dst.As16()
	copy(raw[8:24], s[:])
	copy(raw[24:40], d[:])
	raw[40] = 128 // ICMPv6 Echo Request
	raw[41] = 0
	binary.BigEndian.PutUint16(raw[44:46], ident)
	binary.BigEndian.PutUint16(raw[46:48], seq)
	copy(raw[48:], payload)
	return b
}

func TestICMPLoopbackGuardBlocksCrossSourceIPv6Reentry(t *testing.T) {
	now := time.Unix(1000, 0)
	var callbacks atomic.Int32
	guard := newICMPLoopbackGuard(func() {
		callbacks.Add(1)
	})
	guard.nowFn = func() time.Time { return now }

	tunSrc := netip.MustParseAddr("fdfe:dcba:9876::1")
	ethSrc := netip.MustParseAddr("2001:db8::29")
	dst := netip.MustParseAddr("2606:4700:4700::1111")
	payload := []byte("abcdefghijklmnopqrstuvwabcdefghi")

	innerTun := &fakeDirectRouteDestination{}
	innerEth := &fakeDirectRouteDestination{}
	destTun := &icmpLoopbackDestination{inner: innerTun, guard: guard}
	destEth := &icmpLoopbackDestination{inner: innerEth, guard: guard}

	// Original request from TUN client (id=1, seq=83) should pass through.
	if err := destTun.WritePacket(makeIPv6EchoPacket(tunSrc, dst, 1, 83, payload)); err != nil {
		t.Fatalf("unexpected error on original packet: %v", err)
	}
	if innerTun.written != 1 {
		t.Fatalf("expected original packet forwarded, got written=%d", innerTun.written)
	}

	// Re-entered packet from physical NIC IP with flipped ident (^1 = 65534) must be dropped.
	if err := destEth.WritePacket(makeIPv6EchoPacket(ethSrc, dst, ^uint16(1), 83, payload)); err != nil {
		t.Fatalf("unexpected error on looped packet: %v", err)
	}
	if innerEth.written != 0 {
		t.Fatalf("expected looped packet dropped, got written=%d", innerEth.written)
	}
	if callbacks.Load() != 1 {
		t.Fatalf("expected loopback callback once, got %d", callbacks.Load())
	}

	// Next legitimate sequence number from TUN client must still pass through.
	if err := destTun.WritePacket(makeIPv6EchoPacket(tunSrc, dst, 1, 84, payload)); err != nil {
		t.Fatalf("unexpected error on next seq: %v", err)
	}
	if innerTun.written != 2 {
		t.Fatalf("expected seq 84 forwarded, got written=%d", innerTun.written)
	}
}

func TestICMPLoopbackGuardBlocksSameSourceIPv4PingPong(t *testing.T) {
	now := time.Unix(2000, 0)
	guard := newICMPLoopbackGuard(nil)
	guard.nowFn = func() time.Time { return now }

	src := netip.MustParseAddr("198.18.0.1")
	dst := netip.MustParseAddr("1.1.1.1")
	payload := []byte("test-ipv4-echo")

	inner := &fakeDirectRouteDestination{}
	dest := &icmpLoopbackDestination{inner: inner, guard: guard}

	// Reproduces #2420: same source 198.18.0.1 alternating id 54710 <-> 10825.
	if err := dest.WritePacket(makeIPv4EchoPacket(src, dst, 54710, 1, payload)); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if err := dest.WritePacket(makeIPv4EchoPacket(src, dst, 10825, 1, payload)); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if inner.written != 1 {
		t.Fatalf("expected only initial packet forwarded, got written=%d", inner.written)
	}

	// Replaying the same original (id=54710, seq=1) must NOT be falsely dropped.
	if err := dest.WritePacket(makeIPv4EchoPacket(src, dst, 54710, 1, payload)); err != nil {
		t.Fatalf("unexpected error on repeated client packet: %v", err)
	}
	if inner.written != 2 {
		t.Fatalf("expected repeated original packet forwarded, got written=%d", inner.written)
	}

	// After TTL expiry, even the flipped ident is no longer treated as a loopback.
	now = now.Add(icmpLoopbackTTL + time.Second)
	if err := dest.WritePacket(makeIPv4EchoPacket(src, dst, 10825, 1, payload)); err != nil {
		t.Fatalf("unexpected error after TTL: %v", err)
	}
	if inner.written != 3 {
		t.Fatalf("expected packet after TTL forwarded, got written=%d", inner.written)
	}
}

func TestICMPLoopbackGuardForgetsOnWriteError(t *testing.T) {
	now := time.Unix(3000, 0)
	guard := newICMPLoopbackGuard(nil)
	guard.nowFn = func() time.Time { return now }

	src := netip.MustParseAddr("198.18.0.1")
	dst := netip.MustParseAddr("1.1.1.1")
	payload := []byte("err-case")

	inner := &fakeDirectRouteDestination{err: errors.New("send failed")}
	dest := &icmpLoopbackDestination{inner: inner, guard: guard}

	if err := dest.WritePacket(makeIPv4EchoPacket(src, dst, 42, 1, payload)); err == nil {
		t.Fatal("expected write error")
	}

	inner.err = nil
	if err := dest.WritePacket(makeIPv4EchoPacket(src, dst, ^uint16(42), 1, payload)); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if inner.written != 1 {
		t.Fatalf("failed write should not have registered loopback entry, got written=%d", inner.written)
	}
}

func TestICMPLoopbackGuardBoundsAndNonEchoPassthrough(t *testing.T) {
	now := time.Unix(4000, 0)
	guard := newICMPLoopbackGuard(nil)
	guard.nowFn = func() time.Time { return now }

	// Malformed/short packets must not panic or match.
	if _, ok := parseICMPEchoRequest(nil); ok {
		t.Fatal("nil packet should not parse")
	}
	if _, ok := parseICMPEchoRequest([]byte{0x60, 0, 0, 0}); ok {
		t.Fatal("truncated IPv6 packet should not parse")
	}

	// Non-echo ICMPv6 (e.g. Echo Reply type 129) must pass through untouched.
	nonEcho := makeIPv6EchoPacket(
		netip.MustParseAddr("fdfe:dcba:9876::1"),
		netip.MustParseAddr("2606:4700:4700::1111"),
		1, 1, []byte("reply"),
	)
	nonEcho.Bytes()[40] = 129
	if _, ok := parseICMPEchoRequest(nonEcho.Bytes()); ok {
		t.Fatal("ICMPv6 Echo Reply should not parse as Echo Request")
	}
	nonEcho.Release()

	// Fill past icmpLoopbackMaxEntries to verify bounded eviction.
	src := netip.MustParseAddr("198.18.0.1")
	dst := netip.MustParseAddr("1.1.1.1")
	for i := 0; i < icmpLoopbackMaxEntries+64; i++ {
		meta := icmpEchoMeta{
			source:      src,
			destination: dst,
			ident:       1,
			seq:         uint16(i),
			payloadHash: uint64(i),
		}
		if _, isLoop, _ := guard.checkAndRecord(meta); isLoop {
			t.Fatalf("unexpected loopback at seq=%d", i)
		}
		now = now.Add(time.Millisecond)
	}
	guard.mu.Lock()
	gotLen := len(guard.sent)
	guard.mu.Unlock()
	if gotLen > icmpLoopbackMaxEntries {
		t.Fatalf("sent cache exceeded max entries: got %d, want <= %d", gotLen, icmpLoopbackMaxEntries)
	}
}
