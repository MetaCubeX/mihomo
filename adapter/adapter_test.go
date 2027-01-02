package adapter

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	C "github.com/metacubex/mihomo/constant"
)

type testDialAdapter struct {
	C.ProxyAdapter
	name string
}

func (a *testDialAdapter) Name() string { return a.name }

func (a *testDialAdapter) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", metadata.RemoteAddress())
	if err != nil {
		return nil, err
	}
	return &testConn{ExtendedConn: N.NewExtendedConn(conn)}, nil
}

type testConn struct {
	N.ExtendedConn
	C.Connection
}

func (c *testConn) Upstream() any { return c.ExtendedConn }

func TestURLTestUnifiedDelaySecondHeadTimeout(t *testing.T) {
	prev := UnifiedDelay.Swap(true)
	defer UnifiedDelay.Store(prev)

	var reqCount atomic.Int32
	unblock := make(chan struct{})
	defer close(unblock)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := reqCount.Add(1)
		if n > 1 {
			select {
			case <-unblock:
			case <-r.Context().Done():
			}
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	p := NewProxy(&testDialAdapter{name: "test-proxy"})
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()

	delay, err := p.URLTest(ctx, srv.URL+"/generate_204", nil)
	if err != nil {
		t.Fatalf("expected URLTest to succeed from first HEAD, got err: %v", err)
	}
	if delay == 0 || delay >= 250 {
		t.Fatalf("expected first HEAD delay (<250ms), got %dms (stretched to timeout)", delay)
	}
	if !p.AliveForTestUrl(srv.URL + "/generate_204") {
		t.Fatalf("expected proxy to be marked alive")
	}
	if last := p.LastDelayForTestUrl(srv.URL + "/generate_204"); last != delay {
		t.Fatalf("expected recorded delay %dms, got %dms", delay, last)
	}
}

func TestURLTestUnifiedDelayFirstHeadTimeout(t *testing.T) {
	prev := UnifiedDelay.Swap(true)
	defer UnifiedDelay.Store(prev)

	unblock := make(chan struct{})
	defer close(unblock)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-unblock:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()

	p := NewProxy(&testDialAdapter{name: "test-proxy"})
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()

	delay, err := p.URLTest(ctx, srv.URL+"/generate_204", nil)
	if err == nil {
		t.Fatalf("expected error when first HEAD times out, got delay=%d", delay)
	}
	if p.AliveForTestUrl(srv.URL + "/generate_204") {
		t.Fatalf("expected proxy to be marked dead on first HEAD timeout")
	}
}
