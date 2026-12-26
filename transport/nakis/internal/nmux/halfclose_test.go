package nmux

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/metacubex/mihomo/transport/nakis/internal/scheduler"
)

func newTestPair(t *testing.T, half time.Duration) (*Den, *Den) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	tune := Tune{
		Pacer:            scheduler.HomeTune(),
		TickMin:          time.Second,
		ProbeAfter:       30 * time.Second,
		SilentPing:       60 * time.Second,
		PongTimeout:      10 * time.Second,
		HalfCloseTimeout: half,
	}
	type res struct {
		d   *Den
		err error
	}
	ch := make(chan res, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			ch <- res{err: err}
			return
		}
		ch <- res{d: ServerWith(c, tune)}
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	client := ClientWith(c, tune)
	r := <-ch
	if r.err != nil {
		t.Fatal(r.err)
	}
	t.Cleanup(func() {
		_ = client.Close()
		_ = r.d.Close()
	})
	return client, r.d
}

func openTestFlow(t *testing.T, client, server *Den) (*Wisp, *Wisp) {
	t.Helper()
	addr := []byte{1, 127, 0, 0, 1, 0x1f, 0x90}
	cs, err := client.Open(KindFlow, addr)
	if err != nil {
		t.Fatal(err)
	}
	ss, err := server.Accept()
	if err != nil {
		t.Fatal(err)
	}
	return cs, ss
}

// A half-closed stream may keep receiving data for a long time (uploads with
// long responses, request/response protocols). Activity must keep resetting
// the half-close timer instead of tearing down an actively transferring flow.
func TestHalfCloseActivityResetsTimeout(t *testing.T) {
	client, server := newTestPair(t, 120*time.Millisecond)
	cs, ss := openTestFlow(t, client, server)
	if err := cs.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	errc := make(chan error, 1)
	go func() {
		for i := 0; i < 16; i++ {
			if _, err := ss.Write([]byte{byte(i)}); err != nil {
				errc <- err
				return
			}
			time.Sleep(30 * time.Millisecond)
		}
		errc <- ss.CloseWrite()
	}()
	buf := make([]byte, 1)
	for i := 0; i < 16; i++ {
		if _, err := io.ReadFull(cs, buf); err != nil {
			t.Fatalf("read %d after half-close: %v", i, err)
		}
		if buf[0] != byte(i) {
			t.Fatalf("byte %d = %d", i, buf[0])
		}
	}
	if err := <-errc; err != nil {
		t.Fatalf("server write/close: %v", err)
	}
	// Peer FIN ends the half-closed stream cleanly.
	if _, err := cs.Read(buf); !errors.Is(err, io.EOF) {
		t.Fatalf("final read = %v, want EOF", err)
	}
}

// Without any activity after CloseWrite, the half-close timeout still aborts
// the stalled stream.
func TestHalfCloseIdleStillAborts(t *testing.T) {
	client, server := newTestPair(t, 80*time.Millisecond)
	cs, _ := openTestFlow(t, client, server)
	if err := cs.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if err := cs.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1)
	_, err := cs.Read(buf)
	if !errors.Is(err, ErrReset) {
		t.Fatalf("idle half-close read = %v, want ErrReset", err)
	}
}
