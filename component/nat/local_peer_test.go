package nat

import (
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
)

func testPeer(t *testing.T, table *Table, name string) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if !table.AddForLocalConn("src", name, c) {
		t.Fatal("failed to register", name)
	}
	return c
}

func TestLocalPeerExpiry(t *testing.T) {
	table := New()
	table.GetOrCreate("src", func() C.PacketSender { return nil })
	defer table.Delete("src")
	idle := testPeer(t, table, "idle")
	active := testPeer(t, table, "active")
	e, _ := table.getEntry("src")
	// Advance the ages without sleeping or shortening production deadlines.
	e.mu.Lock()
	for _, p := range e.peers {
		p.used = time.Now().Add(-2 * localPeerIdle)
	}
	e.mu.Unlock()
	if table.GetForLocalConn("src", "active") != active {
		t.Fatal("missing active socket")
	}
	e.expirePeers()
	if table.GetForLocalConn("src", "idle") != nil || !errors.Is(idle.SetDeadline(time.Now()), net.ErrClosed) {
		t.Fatal("idle socket still open")
	}
	if table.GetForLocalConn("src", "active") != active || active.SetDeadline(time.Time{}) != nil {
		t.Fatal("lost active socket")
	}
	replacement := testPeer(t, table, "idle")
	if table.GetForLocalConn("src", "idle") != replacement {
		t.Fatal("failed to recreate peer")
	}
	table.Delete("src")
	table.GetOrCreate("src", func() C.PacketSender { return nil })
	next := testPeer(t, table, "idle")
	e.expirePeers()
	if table.GetForLocalConn("src", "idle") != next || !errors.Is(replacement.SetDeadline(time.Now()), net.ErrClosed) {
		t.Fatal("source reuse broke socket ownership")
	}
}

func TestLocalPeerConcurrentDelete(t *testing.T) {
	table := New()
	table.GetOrCreate("src", func() C.PacketSender { return nil })
	c := testPeer(t, table, "peer")
	e, _ := table.getEntry("src")
	var wg sync.WaitGroup
	for _, fn := range []func(){e.expirePeers, func() { table.GetForLocalConn("src", "peer") }, func() { table.Delete("src") }} {
		wg.Add(1)
		go func(f func()) { defer wg.Done(); f() }(fn)
	}
	wg.Wait()
	if !errors.Is(c.SetDeadline(time.Now()), net.ErrClosed) {
		t.Fatal("source deletion left a socket open")
	}
}

func TestLocalPeerSweepRestart(t *testing.T) {
	table := New()
	table.GetOrCreate("src", func() C.PacketSender { return nil })
	defer table.Delete("src")
	c := testPeer(t, table, "peer")
	e, _ := table.getEntry("src")
	e.mu.Lock()
	e.peers["peer"].used = time.Now().Add(-2 * localPeerIdle)
	e.sweep.Reset(time.Millisecond)
	e.mu.Unlock()
	if err := c.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
		t.Fatal("timer did not close blocked reader", err)
	}
	next := testPeer(t, table, "peer")
	if table.GetForLocalConn("src", "peer") != next {
		t.Fatal("failed to restart idle source")
	}
}
