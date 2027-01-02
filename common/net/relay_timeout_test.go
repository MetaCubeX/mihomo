package net

import (
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// relayTCPPair returns a TCP connection and its peer. TCP connections are needed
// here because net.Pipe does not support CloseWrite.
func relayTCPPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	conn, err := net.DialTimeout("tcp4", listener.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := listener.Accept()
	if err != nil {
		conn.Close()
		t.Fatal(err)
	}
	return conn.(*net.TCPConn), peer.(*net.TCPConn)
}

func startTestRelay(t *testing.T, leftTimeout, rightTimeout time.Duration) (left, right *net.TCPConn, done <-chan struct{}) {
	t.Helper()
	left, relayLeft := relayTCPPair(t)
	right, relayRight := relayTCPPair(t)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		RelayWithHalfCloseTimeout(relayLeft, relayRight, leftTimeout, rightTimeout)
	}()
	t.Cleanup(func() {
		left.Close()
		right.Close()
		relayLeft.Close()
		relayRight.Close()
		select {
		case <-finished:
		case <-time.After(5 * time.Second):
			t.Error("relay did not stop after its connections were closed")
		}
	})
	return left, right, finished
}

func requireRelayEOF(t *testing.T, conn *net.TCPConn) {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	n, err := conn.Read(b[:])
	if n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF, got %d bytes and %v", n, err)
	}
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
}

func requireRelayData(t *testing.T, dst, src *net.TCPConn, value byte) {
	t.Helper()
	if err := src.SetWriteDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := src.Write([]byte{value}); err != nil {
		t.Fatalf("write relay data: %v", err)
	}
	if err := dst.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	if _, err := io.ReadFull(dst, b[:]); err != nil {
		t.Fatalf("read relay data: %v", err)
	}
	if b[0] != value {
		t.Fatalf("expected %d, got %d", value, b[0])
	}
	if err := dst.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
}

func requireRelayRunning(t *testing.T, done <-chan struct{}, duration time.Duration) {
	t.Helper()
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-done:
		t.Fatal("relay stopped unexpectedly")
	case <-timer.C:
	}
}

func requireRelayStopped(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("relay did not stop")
	}
}

func TestRelayHalfCloseIdleTimeout(t *testing.T) {
	for _, direction := range []string{"left", "right"} {
		t.Run(direction, func(t *testing.T) {
			const timeout = 500 * time.Millisecond
			var leftTimeout, rightTimeout time.Duration
			if direction == "left" {
				leftTimeout = timeout
			} else {
				rightTimeout = timeout
			}
			left, right, done := startTestRelay(t, leftTimeout, rightTimeout)
			closing, other := left, right
			if direction == "right" {
				closing, other = right, left
			}
			if err := closing.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			requireRelayEOF(t, other)
			requireRelayStopped(t, done)
			requireRelayEOF(t, closing)
		})
	}
}

func TestRelayHalfCloseDisabled(t *testing.T) {
	for _, tc := range []struct {
		name         string
		rightTimeout time.Duration
	}{
		{name: "both disabled"},
		{name: "opposite direction enabled", rightTimeout: 250 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			left, right, done := startTestRelay(t, 0, tc.rightTimeout)
			if err := left.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			requireRelayEOF(t, right)
			requireRelayRunning(t, done, 750*time.Millisecond)
			requireRelayData(t, left, right, 42)
			if err := right.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			requireRelayEOF(t, left)
			requireRelayStopped(t, done)
		})
	}
}

func TestRelayOpenConnectionsDoNotTimeOut(t *testing.T) {
	const timeout = 250 * time.Millisecond
	left, right, done := startTestRelay(t, timeout, timeout)
	requireRelayRunning(t, done, 750*time.Millisecond)
	requireRelayData(t, left, right, 1)
	requireRelayData(t, right, left, 2)
}

func TestRelayHalfCloseActivityResetsIdleTimeout(t *testing.T) {
	const timeout = 1500 * time.Millisecond
	left, right, done := startTestRelay(t, timeout, 0)
	if err := left.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	requireRelayEOF(t, right)
	// Keep forwarding for longer than the idle allowance. Each successful write
	// must extend the remaining time; stopping traffic must still close the relay.
	for i := 0; i < 8; i++ {
		requireRelayRunning(t, done, 250*time.Millisecond)
		requireRelayData(t, left, right, byte(i))
	}
	requireRelayStopped(t, done)
	requireRelayEOF(t, left)
}

// blockingRelayConn models a logical stream whose Write only returns after Close.
// The timeout must close it to unblock the copy goroutine.
type blockingRelayConn struct {
	net.Conn
	blocked chan struct{}
	closed  chan struct{}
	once    sync.Once
}

func (c *blockingRelayConn) Write(p []byte) (int, error) {
	select {
	case <-c.blocked:
	default:
		close(c.blocked)
	}
	<-c.closed
	return 0, net.ErrClosed
}

func (c *blockingRelayConn) CloseWrite() error { return c.Conn.(*net.TCPConn).CloseWrite() }
func (c *blockingRelayConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

type closeWriteErrorConn struct{ net.Conn }

func (c *closeWriteErrorConn) CloseWrite() error { return errors.New("simulated CloseWrite failure") }

func TestRelayHalfCloseUnblocksPendingWrite(t *testing.T) {
	left, relayLeft := relayTCPPair(t)
	right, relayRight := relayTCPPair(t)
	blocked := &blockingRelayConn{Conn: relayLeft, blocked: make(chan struct{}), closed: make(chan struct{})}
	done := make(chan struct{})
	go func() {
		defer close(done)
		RelayWithHalfCloseTimeout(blocked, relayRight, time.Second, 0)
	}()
	defer func() {
		left.Close()
		right.Close()
		blocked.Close()
		relayRight.Close()
	}()
	if err := left.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	requireRelayEOF(t, right)
	if _, err := right.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-blocked.blocked:
	case <-time.After(5 * time.Second):
		t.Fatal("write did not block")
	}
	requireRelayStopped(t, done)
	select {
	case <-blocked.closed:
	default:
		t.Fatal("timed out relay did not close the blocked stream")
	}
}

func TestRelayHalfCloseWriteFailureClosesBoth(t *testing.T) {
	left, relayLeft := relayTCPPair(t)
	right, relayRight := relayTCPPair(t)
	defer left.Close()
	defer right.Close()
	defer relayLeft.Close()
	defer relayRight.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		RelayWithHalfCloseTimeout(relayLeft, &closeWriteErrorConn{relayRight}, time.Second, 0)
	}()
	if err := left.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	requireRelayStopped(t, done)
	requireRelayEOF(t, right)
	requireRelayEOF(t, left)
}
