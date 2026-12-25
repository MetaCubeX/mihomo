//go:build !no_tsubasa

package tsubasa

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

func testStream(t *testing.T) (*Client, *stream) {
	t.Helper()
	c, _ := testPacketConn(t)
	c.initialMax, c.connMax = streamWindow, connWindow
	conn, err := c.OpenStream(context.Background(), "example.org:443")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return c, conn.(*stream)
}

func TestStreamReassembly(t *testing.T) {
	c, s := testStream(t)
	// FIN 先到，重传段覆盖两个非连续片段，并与右端重叠。
	for _, p := range []struct {
		start uint64
		data  string
		fin   bool
	}{
		{10, "kl", true}, {6, "gh", false}, {4, "ef", false}, {6, "gh", false},
		{3, "defghijk", false}, {0, "abcde", false},
	} {
		c.deliver(streamFrame{kind: frameData, id: s.id, offset: p.start, data: []byte(p.data), fin: p.fin})
	}
	s.SetReadDeadline(time.Now().Add(time.Second))
	b, err := io.ReadAll(s)
	if err != nil || string(b) != "abcdefghijkl" || c.buffered != 0 || c.consumed != 12 {
		t.Fatalf("reassembly %q, buffered=%d consumed=%d err=%v", b, c.buffered, c.consumed, err)
	}
}

func TestStreamHalfCloseAndCredit(t *testing.T) {
	c, s := testStream(t)
	c.deliver(streamFrame{kind: frameLimit, id: s.id, value: 3})
	s.SetWriteDeadline(time.Now().Add(20 * time.Millisecond))
	if n, err := s.Write([]byte("abcd")); n != 3 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("short write %d: %v", n, err)
	}
	c.deliver(streamFrame{kind: frameLimit, id: s.id, value: 4})
	s.SetWriteDeadline(time.Time{})
	if n, err := s.Write([]byte("d")); n != 1 || err != nil {
		t.Fatalf("resumed write %d: %v", n, err)
	}
	if err := s.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Write([]byte("e")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("write after FIN: %v", err)
	}
	c.deliver(streamFrame{kind: frameData, id: s.id, data: []byte("ok")})
	var b [2]byte
	if _, err := io.ReadFull(s, b[:]); err != nil || string(b[:]) != "ok" {
		t.Fatalf("read after FIN: %v", err)
	}
	s.Close()
	for _, end := range []uint64{creditStep, creditStep - 1, creditStep, creditStep + 2} {
		c.deliver(streamFrame{kind: frameData, id: s.id, offset: end - 1, data: []byte{0}, fin: end > creditStep})
	}
	if c.buffered != 0 || c.consumed != creditStep+2 || c.lastCredit != creditStep || len(c.retired) != 0 {
		t.Fatalf("lost connection credit: buffered=%d consumed=%d last=%d", c.buffered, c.consumed, c.lastCredit)
	}
}

func TestStreamOpenBackpressure(t *testing.T) {
	c, _ := testStream(t)
	c.sender.window = 1
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := c.OpenStream(ctx, "example.org:80"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("blocked open: %v", err)
	}
	c.sender.ack(&ackReport{largest: 1, next: 2}, time.Now())
	if _, err := c.OpenStream(context.Background(), "example.org:80"); err != nil {
		t.Fatal(err)
	}
}

func TestStreamAckIncludesPathReport(t *testing.T) {
	c, _ := testPacketConn(t)
	c.paths = []net.Conn{nil, nil}
	defer func() { c.paths = nil }()
	c.reportEvery = 250 * time.Millisecond
	now := time.Now()
	c.stats[1] = pathStats{highest: 31, packets: 25, bytes: 13000, arrived: now, reported: now, dirty: true}
	c.receiver = receiver{largest: 10, next: 11}
	c.sendAck()
	p := <-c.out
	if p.path != 1 || p.frame[0] != 0x8f {
		t.Fatalf("path %d frame %x", p.path, p.frame)
	}
	n := int(binary.BigEndian.Uint16(p.frame[1:]))
	fields := p.frame[7+n:]
	if len(fields) != 41 || fields[0] != 1 || fields[1] != 37 || fields[2] != 1 ||
		binary.BigEndian.Uint64(fields[3:]) != 31 || binary.BigEndian.Uint16(fields[39:]) != 39 {
		t.Fatalf("wrong report %x", fields)
	}
}
