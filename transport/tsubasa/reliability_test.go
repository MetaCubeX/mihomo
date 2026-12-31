package tsubasa

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A deterministic lossy path. Discard part of the first handshake, then
// drop, duplicate and reorder *sealed* datagrams on the way to the receiver.
type impairedConn struct {
	net.PacketConn
	mu   sync.Mutex
	at   int
	data int
	held []byte
}

func (c *impairedConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.at++
	if c.at == 1 || c.at == 3 {
		return len(b), nil
	}
	if len(b) > 800 && b[0]&quicHeaderMask != quicHeaderMask {
		c.data++
		switch c.data % 17 {
		case 2:
			return len(b), nil
		case 4:
			c.held = bytes.Clone(b)
			return len(b), nil
		case 7:
			if _, err := c.PacketConn.WriteTo(b, addr); err != nil {
				return 0, err
			}
		}
	}
	n, err := c.PacketConn.WriteTo(b, addr)
	if err == nil && c.held != nil {
		_, err = c.PacketConn.WriteTo(c.held, addr)
		c.held = nil
	}
	return n, err
}

func TestStreamRecovery(t *testing.T) {
	for _, mode := range []string{"", "quic"} {
		client := testPair(t, Config{Look: mode, FEC: true}, echoHandler, func(c net.PacketConn, _ net.Addr) net.PacketConn {
			return &impairedConn{PacketConn: c}
		})
		conn, err := client.DialContext(context.Background(), "tcp", "host.example:443")
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		want := randomBytes(512 << 10)
		if _, err = conn.Write(want); err != nil {
			t.Fatal(err)
		}
		conn.CloseWrite()
		got, err := io.ReadAll(conn)
		conn.Close()
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%q read %d/%d: %v", mode, len(got), len(want), err)
		}
	}
}

func TestFlowControl(t *testing.T) {
	if testing.Short() {
		t.Skip("transfer beyond stream and connection windows")
	}
	// Each write must resume after the scheduler drains part of this stream.
	client := testPair(t, Config{StreamSendBuffer: 48 << 10}, echoHandler, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := client.DialContext(ctx, "tcp", "example.org:443")
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
			conn.SetDeadline(deadline)
			want := randomBytes(64 << 10)
			got := make([]byte, len(want))
			for n := 0; n <= streamWindow; n += len(want) {
				if _, err = conn.Write(want); err != nil {
					t.Error(n, err)
					return
				}
				if _, err = io.ReadFull(conn, got); err != nil || !bytes.Equal(got, want) {
					t.Error(n, err)
					return
				}
			}
		}()
	}
	wg.Wait()
}

func TestStreamCredit(t *testing.T) {
	s := newSession(&wire{client: true, caps: capabilities}, Config{MTU: DefaultMTU}, nil, nil)
	m := s.newMux(1)
	m.sendMax = 400
	a, b := m.newStream(1), m.newStream(3)
	for _, c := range []*Conn{a, b} {
		if _, err := c.Write(make([]byte, 200)); err != nil {
			t.Fatal(err)
		}
	}
	if m.sent != 0 || a.sendable() != 100 || b.sendable() != 100 {
		t.Fatal("queued data spent credit before a path was selected")
	}
	if m.sendAllowance(m.tx.writers) != streamWindow/2 || m.sendAllowance(maxStreams) != 32<<10 {
		t.Fatal("default send budget did not follow queued TCP streams")
	}
	ready, blocked := a.writeSignal().wait(), b.writeSignal().wait()
	a.appendStream(nil, 1000, &memberFlags{})
	select {
	case <-ready:
	default:
		t.Fatal("sender did not wake its writer")
	}
	select {
	case <-blocked:
		t.Fatal("sender woke a different stream")
	default:
	}
	m.readyStreams(s.epoch)
	if m.tx.eligible == 0 || m.tx.ready[0] != b || b.sendable() != 75 || a.sendable() != 0 {
		t.Fatal("stalled reader blocked a second stream")
	}
	m.grant(a.id, a.sendMax)
	if a.sendable() != 75 {
		t.Fatal("repeated limit did not acknowledge reader progress")
	}
	b.receive(3, []byte("def"), false, nil)
	if b.progress() != 6 {
		t.Fatal("a gap stalled the receive window")
	}
	b.receive(0, []byte("abc"), false, nil)
	if b.contiguous != 6 || b.progress() != 0 {
		t.Fatal("unread contiguous data advanced the receive window")
	}
	b.Reset(resetRejected)
	if m.tx.writers != 1 || m.sendAllowance(m.tx.writers) != streamWindow || m.tx.backlog != a.output.Len() {
		t.Fatal("reset kept a share of the send buffer")
	}
	m.resize(Config{StreamSendBuffer: 4096}.limits())
	if m.sendAllowance(2) != 4096 {
		t.Fatal("explicit per-stream buffer changed with the stream count")
	}
}

func TestStreamDeadlines(t *testing.T) {
	client := testPair(t, Config{}, func(_, _ string, c *Conn) {
		defer c.Close()
		// Do not read, so the client must wait for flow control.
		<-c.done
	}, nil)
	c, err := client.DialContext(context.Background(), "tcp", "host.example:80")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	reading := make(chan error, 1)
	go func() {
		_, err := c.Read(make([]byte, 1))
		reading <- err
	}()
	c.SetReadDeadline(time.Now().Add(time.Millisecond))
	if err := <-reading; !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
	c.mu.Lock()
	c.sendMax = 0
	c.mu.Unlock()
	if _, err = c.Write(make([]byte, streamWindow-3)); err != nil {
		t.Fatal(err)
	}
	c.SetWriteDeadline(time.Now().Add(15 * time.Millisecond))
	n, err := c.Write([]byte("abcdef"))
	if n != 3 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("write returned %d, %v", n, err)
	}
	c.SetDeadline(time.Time{})
	done := make(chan error, 2)
	go func() { _, err := c.Write([]byte("x")); done <- err }()
	go func() { _, err := c.Read(make([]byte, 1)); done <- err }()
	client.Close()
	for i := 0; i < 2; i++ {
		select {
		case err := <-done:
			if !errors.Is(err, net.ErrClosed) {
				t.Error(err)
			}
		case <-time.After(time.Second):
			t.Fatal("blocked operation was not interrupted by client close")
		}
	}
}

func TestClientCancellation(t *testing.T) {
	var calls atomic.Int32
	blocked := make(chan struct{})
	dial := func(ctx context.Context) (net.PacketConn, net.Addr, error) {
		calls.Add(1)
		close(blocked)
		<-ctx.Done()
		return nil, nil, ctx.Err()
	}
	client, err := NewClient(Config{Password: testPassword}, []ServerDialer{{Dial: dial}})
	if err != nil {
		t.Fatal(err)
	}
	client.keys = testCredentials()
	done := make(chan error, 1)
	go func() {
		_, err := client.ListenPacket(context.Background())
		done <- err
	}()
	<-blocked
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err = client.DialContext(ctx, "tcp", "example.org:443"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	client.Close()
	if err := <-done; !errors.Is(err, context.Canceled) && !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatal("second dial started")
	}
}

func nextStreamFrame(t *testing.T, m *mux) []byte {
	t.Helper()
	now := time.Now()
	next := now.Add(time.Second)
	f := m.startTurn(now).nextFrame(now, &next)
	if f.data == nil {
		t.Fatal("expected a stream frame")
	}
	return f.data
}

func TestEarlyUDP(t *testing.T) {
	for _, useFEC := range []bool{false, true} {
		config := Config{MTU: 1250, FEC: useFEC}
		config.fecDefaults()
		s := newSession(&wire{caps: capabilities, client: true}, config, nil, nil)
		c, err := s.newMux(55).open("udp:example.org:53")
		if err != nil {
			t.Fatal(err)
		}
		open := nextStreamFrame(t, c.mux)
		queue := make(chan outboundFrame, pathQueueSize)
		s.paths[0].writes.queue = queue
		payload := bytes.Repeat([]byte{0x12}, 4800)
		if _, err = c.Write(payload); err != nil {
			t.Fatal(err)
		}
		recv := newSession(&wire{caps: capabilities}, config, nil, nil)
		streams := make(chan net.Conn, 1)
		recv.handler = func(network, address string, c *Conn) {
			streams <- c
		}
		var frames [][]byte
		s.dispatch(s)
		for len(queue) > 0 {
			frames = append(frames, (<-queue).data)
		}
		for i := len(frames) - 1; i >= 0; i-- {
			v := frames[i]
			if useFEC {
				if i != 1 {
					recv.receiveFEC(v[0], v[1:], time.Now())
				}
			} else {
				recv.receiveData(v[0], v[1:], time.Now())
			}
		}
		if len(recv.muxes) != 0 || len(recv.early) != 1 {
			t.Fatal("expected one datagram waiting for STREAM")
		}
		recv.receiveStream(0, open[0], open[1:], time.Now(), nil)
		recv.tick(time.Now())
		select {
		case in := <-streams:
			in.SetReadDeadline(time.Now().Add(time.Second))
			data := make([]byte, maxPacketSize)
			if n, err := in.Read(data); err != nil || !bytes.Equal(data[:n], payload) {
				t.Fatalf("early datagram, fec=%v, n=%d, %v", useFEC, n, err)
			}
			in.Close()
		case <-time.After(time.Second):
			t.Fatal("no stream opened")
		}
	}
}

func TestDatagramBurst(t *testing.T) {
	config := Config{MTU: 1250, FEC: true}
	config.fecDefaults()
	sender := newSession(&wire{caps: capabilities, client: true}, config, nil, nil)
	flow, err := sender.newMux(1).open("udp:example.org:53")
	if err != nil {
		t.Fatal(err)
	}
	open := nextStreamFrame(t, flow.mux)
	receiver := newSession(&wire{caps: capabilities}, config, nil, nil)
	streams := make(chan *Conn, 1)
	receiver.handler = func(_, _ string, c *Conn) { streams <- c }
	receiver.receiveStream(0, open[0], open[1:], time.Now(), nil)
	receiver.tick(time.Now())
	in := <-streams
	// A bulk transfer has already used the credit for sparse generations.
	sender.group.alone = time.Now().Add(time.Second)
	var frames [][]byte
	for i := 0; i < 16; i++ {
		if _, err := flow.Write([]byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
		for len(sender.out) > 0 {
			frames = append(frames, (<-sender.out).data)
		}
	}
	if len(frames) != 17 {
		t.Fatalf("burst used %d packets", len(frames))
	}
	for i, frame := range frames {
		if i == 5 {
			continue
		}
		receiver.receiveFEC(frame[0], frame[1:], time.Now())
	}
	in.SetDeadline(time.Now().Add(time.Second))
	for i := 0; i < 16; i++ {
		p, err := in.ReadDatagram()
		if err != nil || len(p) != 1 || int(p[0]) != i {
			t.Fatal("datagram out of order after repair", i, p, err)
		}
	}
}

func TestQueuedStreamClose(t *testing.T) {
	for _, reset := range []bool{false, true} {
		s := newSession(&wire{client: true, caps: capShort}, Config{MTU: DefaultMTU}, nil, nil)
		s.paths[0] = measuredLane(0, s.epoch, 10*time.Millisecond, 4e6).udpPath
		m := s.newMux(1)
		c, err := m.open("example.org:443")
		if err != nil {
			t.Fatal(err)
		}
		data := bytes.Repeat([]byte("x"), 2*DefaultMTU)
		if _, err = c.Write(data); err != nil {
			t.Fatal(err)
		}
		c.Close()
		if reset {
			m.peerReset(c.id, resetRejected)
			m.readyStreams(s.epoch)
			if m.sent != 0 || m.tx.backlog != 0 || m.tx.eligible != 0 {
				t.Fatal("reset left queued data or held credit")
			}
			continue
		}
		var got []byte
		var fin bool
		for i := 0; i < 3; i++ {
			frame := nextStreamFrame(t, m)
			p, ok := parseStreamPacket(frame[streamHeaderSize:])
			if !ok || p.index != i || p.first != 1 {
				t.Fatal("invalid member", i)
			}
			if i < 2 && len(frame) != s.payloadLimit() {
				t.Fatal("LAST did not fill the packet", len(frame))
			}
			for _, f := range p.frames {
				if f.kind == streamData {
					got = append(got, f.data...)
					fin = f.fin
				}
			}
		}
		if !fin || !bytes.Equal(got, data) {
			t.Fatal("close dropped the final write")
		}
	}
}

func TestStreamCut(t *testing.T) {
	data := bytes.Repeat([]byte("broken response"), 1024)
	client := testPair(t, Config{}, func(_, _ string, c *Conn) {
		defer c.Close()
		if _, err := c.Write(data); err != nil {
			t.Error(err)
		}
		c.Cut()
	}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := client.DialContext(ctx, "tcp", "example.org:443")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// Let the reset arrive before the application reads any of the reply.
	c.mu.Lock()
	for c.closed == nil && c.err == nil {
		ch := c.readable.wait()
		c.mu.Unlock()
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-ch:
		}
		c.mu.Lock()
	}
	c.mu.Unlock()
	got, err := io.ReadAll(c)
	var reset *ResetError
	if !bytes.Equal(got, data) || !errors.As(err, &reset) || reset.Code != 3 {
		t.Fatalf("read %d of %d bytes, %v", len(got), len(data), err)
	}
}

func TestResetQueuedInput(t *testing.T) {
	s := newSession(&wire{client: true, caps: capabilities}, Config{MTU: DefaultMTU}, nil, nil)
	m := s.newMux(1)
	c, err := m.open("example.org:443")
	if err != nil {
		t.Fatal(err)
	}
	// Both segments came in one packet. Reset drops the second one,
	// but the application can still read the first in parts.
	buf := s.buffers.get(6)
	buf.data = append(buf.data, "abcghi"...)
	c.receive(0, buf.data[:3], false, buf)
	c.receive(6, buf.data[3:], false, buf)
	buf.release()
	m.peerReset(c.id, resetEnded)
	if _, err := c.Write([]byte("x")); !errors.Is(err, ErrReset) || m.consumed != 9 {
		t.Fatal("reset left the writer open or held credit", err, m.consumed)
	}
	var first [1]byte
	if n, err := c.Read(first[:]); n != 1 || err != nil || first[0] != 'a' || len(s.buffers.free) != 0 {
		t.Fatal("released a partially read packet", n, err)
	}
	got, err := io.ReadAll(c)
	c.Close()
	if string(got) != "bc" || !errors.Is(err, ErrReset) || m.consumed != 9 || len(s.buffers.free) != 1 {
		t.Fatal("reset crossed a gap or returned credit twice", got, err, m.consumed)
	}
	u, err := m.open("udp:example.org:53")
	if err != nil {
		t.Fatal(err)
	}
	m.datagram(u.id, []byte("reply"))
	m.peerReset(u.id, resetRejected)
	if p, err := u.ReadDatagram(); err != nil || string(p) != "reply" {
		t.Fatal(p, err)
	}
	if _, err := u.ReadDatagram(); !errors.Is(err, ErrReset) || m.queuedBytes != 0 {
		t.Fatal(err, m.queuedBytes)
	}
	// The peer may reset a stream before its OPEN arrives.
	peer := newSession(&wire{caps: capabilities}, Config{MTU: DefaultMTU}, nil, nil).newMux(1)
	peer.datagram(1, []byte("early"))
	peer.peerReset(1, resetRejected)
	if peer.queuedBytes != 0 || peer.peerStream(1) != nil {
		t.Fatal("unclaimed datagram survived a reset before OPEN")
	}
}
