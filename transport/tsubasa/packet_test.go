//go:build !no_tsubasa

package tsubasa

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"
)

func testPacketConn(t *testing.T) (*Client, *packetConn) {
	t.Helper()
	c := &Client{
		keys: &sessionKeys{datagrams: true}, budget: 1200,
		done: make(chan struct{}), wake: make(chan struct{}),
		out: make(chan outgoing, 1024), flows: make(map[uint64]*stream),
	}
	c.sender.init()
	t.Cleanup(c.Close)
	conn, err := c.ListenPacket()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return c, conn.(*packetConn)
}

func TestPacketConnDestinations(t *testing.T) {
	c, p := testPacketConn(t)
	a := netip.MustParseAddrPort("192.0.2.1:53")
	b := netip.MustParseAddrPort("[2001:db8::1]:53")
	for _, ap := range []netip.AddrPort{a, netip.MustParseAddrPort("[::ffff:192.0.2.1]:53"), b} {
		if n, err := p.WriteTo([]byte("abc"), net.UDPAddrFromAddrPort(ap)); err != nil || n != 3 {
			t.Fatalf("write to %v: n=%d err=%v", ap, n, err)
		}
	}
	if len(c.flows) != 2 || p.flows[a] == nil || p.flows[b] == nil {
		t.Fatal("expected one stream per normalized destination")
	}
	first := p.flows[a]
	c.mu.Lock()
	c.deliver(streamFrame{kind: frameReset, id: first.id})
	c.deliver(streamFrame{kind: frameDatagram, id: p.flows[b].id, data: []byte("reply")})
	c.mu.Unlock()
	if err := p.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.ReadFrom(nil); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expired read: %v", err)
	}
	if err := p.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	data, _, from, err := p.WaitReadFrom()
	if err != nil || string(data) != "reply" || from.String() != b.String() {
		t.Fatalf("read %q from %v: %v", data, from, err)
	}
	if _, err = p.WriteTo([]byte("retry"), net.UDPAddrFromAddrPort(a)); err != nil || p.flows[a] == first {
		t.Fatalf("reopen reset destination: %v", err)
	}
	if err = p.Close(); err != nil || len(c.flows) != 0 || len(p.flows) != 0 {
		t.Fatalf("close left active streams: %v", err)
	}
}

func TestPacketConnLimits(t *testing.T) {
	if _, err := (&Client{keys: &sessionKeys{}}).ListenPacket(); err == nil {
		t.Fatal("accepted session without datagram support")
	}
	c, p := testPacketConn(t)
	c.sender.window = sendWindow
	addr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 53}
	if _, err := p.WriteTo(make([]byte, c.budget-63), addr); err == nil || len(p.flows) != 0 {
		t.Fatal("oversized datagram should fail before opening a stream")
	}
	if err := p.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	for addr.Port = 1; addr.Port <= 256; addr.Port++ {
		if _, err := p.WriteTo([]byte("a"), addr); err != nil {
			t.Fatalf("destination %d: %v", addr.Port, err)
		}
	}
	if _, err := p.WriteTo([]byte("b"), addr); err == nil || len(c.flows) != 256 {
		t.Fatal("allowed too many destinations")
	}
}

func TestPacketConnBlockedWrite(t *testing.T) {
	for _, tc := range []struct {
		name string
		wake func(*packetConn) error
		want error
	}{
		{"close", (*packetConn).Close, net.ErrClosed},
		{"timeout", func(p *packetConn) error { return p.SetWriteDeadline(time.Now()) }, os.ErrDeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, p := testPacketConn(t)
			c.sender.window = 1 // Open 占满窗口，首个数据报必须等待。
			result := make(chan error, 1)
			go func() {
				_, err := p.WriteTo([]byte("a"), &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 53})
				result <- err
			}()
			select {
			case <-c.out:
			case <-time.After(time.Second):
				t.Fatal("missing Open")
			}
			if err := tc.wake(p); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-result:
				if !errors.Is(err, tc.want) {
					t.Fatalf("blocked write: %v, want %v", err, tc.want)
				}
			case <-time.After(time.Second):
				t.Fatal("write did not wake")
			}
		})
	}
}
