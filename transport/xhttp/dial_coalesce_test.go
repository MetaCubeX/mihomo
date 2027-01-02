package xhttp

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/http"
	"github.com/metacubex/http/http2"
)

type trackedH2Server struct {
	ln     net.Listener
	mu     sync.Mutex
	conns  []net.Conn
	closed bool
}

func startTestH2Server(t *testing.T, handler http.Handler) *trackedH2Server {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &trackedH2Server{ln: ln}
	h2 := &http2.Server{}

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			srv.mu.Lock()
			if srv.closed {
				srv.mu.Unlock()
				_ = c.Close()
				return
			}
			srv.conns = append(srv.conns, c)
			srv.mu.Unlock()

			go h2.ServeConn(c, &http2.ServeConnOpts{
				Handler: handler,
			})
		}
	}()

	t.Cleanup(func() {
		srv.CloseAll()
		_ = ln.Close()
	})
	return srv
}

func (s *trackedH2Server) Addr() string {
	return s.ln.Addr().String()
}

func (s *trackedH2Server) CloseConns() {
	s.mu.Lock()
	conns := s.conns
	s.conns = nil
	s.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (s *trackedH2Server) CloseAll() {
	s.mu.Lock()
	s.closed = true
	conns := s.conns
	s.conns = nil
	s.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func TestNewTransportDialCoalescingColdStart(t *testing.T) {
	srv := startTestH2Server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	var dialCount atomic.Int64
	rt := NewTransport(
		func(ctx context.Context) (net.Conn, error) {
			dialCount.Add(1)
			time.Sleep(40 * time.Millisecond)
			return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Addr())
		},
		func(_ context.Context, conn net.Conn, _ bool) (net.Conn, error) {
			return conn, nil
		},
		nil,
		[]string{"h2"},
		-1,
		0,
	)
	defer rt.(*http.Transport).CloseIdleConnections()

	const workers = 12
	start := make(chan struct{})
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://example.test/", nil)
			if err != nil {
				errs <- err
				return
			}
			resp, err := rt.RoundTrip(req)
			if err != nil {
				errs <- err
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}()
	}

	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("unexpected RoundTrip error: %v", err)
	}

	if got := dialCount.Load(); got != 1 {
		t.Fatalf("expected 1 coalesced dial on cold start, got %d", got)
	}
}

func TestNewTransportDialCoalescingReconnect(t *testing.T) {
	srv := startTestH2Server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	var dialCount atomic.Int64
	rt := NewTransport(
		func(ctx context.Context) (net.Conn, error) {
			dialCount.Add(1)
			time.Sleep(40 * time.Millisecond)
			return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Addr())
		},
		func(_ context.Context, conn net.Conn, _ bool) (net.Conn, error) {
			return conn, nil
		},
		nil,
		[]string{"h2"},
		-1,
		0,
	)
	defer rt.(*http.Transport).CloseIdleConnections()

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://example.test/", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if got := dialCount.Load(); got != 1 {
		t.Fatalf("expected initial dial count 1, got %d", got)
	}

	// Simulate abrupt connection drop and give the client readLoop a moment to observe EOF.
	srv.CloseConns()
	time.Sleep(20 * time.Millisecond)

	const workers = 12
	start := make(chan struct{})
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			r, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://example.test/", nil)
			if err != nil {
				errs <- err
				return
			}
			resp, err := rt.RoundTrip(r)
			if err != nil {
				errs <- err
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}()
	}

	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("unexpected reconnect RoundTrip error: %v", err)
	}

	if got := dialCount.Load(); got != 2 {
		t.Fatalf("expected 1 coalesced reconnect dial (total 2), got %d", got)
	}
}

func TestNewTransportDialCoalescingCancelDoesNotBreakWaiters(t *testing.T) {
	srv := startTestH2Server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	var dialCount atomic.Int64
	dialStarted := make(chan struct{})
	allowDialFinish := make(chan struct{})
	var once sync.Once

	rt := NewTransport(
		func(ctx context.Context) (net.Conn, error) {
			dialCount.Add(1)
			once.Do(func() {
				close(dialStarted)
				<-allowDialFinish
			})
			return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Addr())
		},
		func(_ context.Context, conn net.Conn, _ bool) (net.Conn, error) {
			return conn, nil
		},
		nil,
		[]string{"h2"},
		-1,
		0,
	)
	defer rt.(*http.Transport).CloseIdleConnections()

	ctx1, cancel1 := context.WithCancel(context.Background())
	defer cancel1()
	err1Ch := make(chan error, 1)
	go func() {
		req, err := http.NewRequestWithContext(ctx1, http.MethodGet, "https://example.test/", nil)
		if err != nil {
			err1Ch <- err
			return
		}
		resp, err := rt.RoundTrip(req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		err1Ch <- err
	}()

	<-dialStarted

	const waiters = 2
	waiterErrs := make(chan error, waiters)
	var wg sync.WaitGroup
	for i := 0; i < waiters; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://example.test/", nil)
			if err != nil {
				waiterErrs <- err
				return
			}
			resp, err := rt.RoundTrip(req)
			if err != nil {
				waiterErrs <- err
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}()
	}

	// Give waiters time to enqueue on the in-flight dial before canceling caller 1.
	time.Sleep(25 * time.Millisecond)
	cancel1()

	select {
	case err1 := <-err1Ch:
		if !errors.Is(err1, context.Canceled) {
			t.Fatalf("expected caller 1 context.Canceled, got %v", err1)
		}
	case <-time.After(2 * time.Second):
		close(allowDialFinish)
		t.Fatal("caller 1 did not return promptly on context cancel")
	}

	close(allowDialFinish)
	wg.Wait()
	close(waiterErrs)
	for err := range waiterErrs {
		t.Fatalf("waiter failed after caller 1 cancel: %v", err)
	}

	if got := dialCount.Load(); got != 1 {
		t.Fatalf("expected 1 coalesced dial, got %d", got)
	}
}

func TestClientReuseDialCoalescingColdStart(t *testing.T) {
	srv := startTestH2Server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		_, _ = io.Copy(w, r.Body)
	}))

	var dialCount atomic.Int64
	client, err := NewClient(&Config{
		Host: "example.test",
		Path: "/xhttp",
		Mode: "stream-one",
		ReuseConfig: &ReuseConfig{
			MaxConnections: "2",
		},
	}, func() http.RoundTripper {
		return NewTransport(
			func(ctx context.Context) (net.Conn, error) {
				dialCount.Add(1)
				time.Sleep(40 * time.Millisecond)
				return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Addr())
			},
			func(_ context.Context, conn net.Conn, _ bool) (net.Conn, error) {
				return conn, nil
			},
			nil,
			[]string{"h2"},
			-1,
			0,
		)
	}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	const workers = 12
	start := make(chan struct{})
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			conn, err := client.Dial(context.Background())
			if err != nil {
				errs <- err
				return
			}
			_ = conn.Close()
		}()
	}

	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("unexpected Dial error: %v", err)
	}

	if got := dialCount.Load(); got > 2 {
		t.Fatalf("expected at most 2 coalesced dials matching max-connections=2, got %d", got)
	}
}

func TestReuseManagerConcurrentReleaseDuringExpiry(t *testing.T) {
	var created atomic.Int64
	manager, err := NewReuseManager(&ReuseConfig{
		MaxConcurrency:   "4",
		MaxConnections:   "2",
		HMaxRequestTimes: "50",
		HMaxReusableSecs: "1",
	}, makeTestTransportFactory(&created))
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()

	var wg sync.WaitGroup
	errs := make(chan string, 1)
	stop := make(chan struct{})
	time.AfterFunc(1200*time.Millisecond, func() { close(stop) })

	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				rt := manager.GetTransport().(*ReuseTransport)
				if rt.entry.isClosed() {
					select {
					case errs <- "GetTransport returned already-closed entry":
					default:
					}
					return
				}
				_ = rt.Close()
			}
		}()
	}

	wg.Wait()
	select {
	case msg := <-errs:
		t.Fatal(msg)
	default:
	}
}

func TestClientReuseRotationWithActiveStreamAndCoalescing(t *testing.T) {
	srv := startTestH2Server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		flusher, hasFlusher := w.(http.Flusher)
		if hasFlusher {
			flusher.Flush()
		}
		buf := make([]byte, 1024)
		for {
			n, err := r.Body.Read(buf)
			if n > 0 {
				if _, werr := w.Write(buf[:n]); werr != nil {
					return
				}
				if hasFlusher {
					flusher.Flush()
				}
			}
			if err != nil {
				return
			}
		}
	}))

	var dialCount atomic.Int64
	client, err := NewClient(&Config{
		Host: "example.test",
		Path: "/xhttp",
		Mode: "stream-one",
		ReuseConfig: &ReuseConfig{
			MaxConnections:   "2",
			HMaxRequestTimes: "4",
			HMaxReusableSecs: "1",
		},
	}, func() http.RoundTripper {
		return NewTransport(
			func(ctx context.Context) (net.Conn, error) {
				dialCount.Add(1)
				time.Sleep(30 * time.Millisecond)
				return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Addr())
			},
			func(_ context.Context, conn net.Conn, _ bool) (net.Conn, error) {
				return conn, nil
			},
			nil,
			[]string{"h2"},
			-1,
			0,
		)
	}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	// Keep a long-lived stream open across rotation boundaries.
	longConn, err := client.Dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer longConn.Close()

	// Wait past HMaxReusableSecs so the long-lived entry becomes unreusable while still open.
	time.Sleep(1100 * time.Millisecond)

	// Burst 8 concurrent requests across rotation boundaries (HMaxRequestTimes=4).
	const workers = 8
	start := make(chan struct{})
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			c, err := client.Dial(context.Background())
			if err != nil {
				errs <- err
				return
			}
			_ = c.Close()
		}()
	}

	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("unexpected rotated Dial error: %v", err)
	}

	// 1 dial for longConn, plus at most 2 coalesced dials for the 8 rotated requests (HMaxRequestTimes=4).
	if got := dialCount.Load(); got > 4 {
		t.Fatalf("expected coalesced dials during rotation (<= 4), got %d", got)
	}

	// Ensure the long-lived stream remained intact throughout rotation.
	if _, err := longConn.Write([]byte("ping")); err != nil {
		t.Fatalf("long-lived stream write failed after rotation: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(longConn, buf); err != nil {
		t.Fatalf("long-lived stream read failed after rotation: %v", err)
	}
	if string(buf) != "ping" {
		t.Fatalf("expected echo 'ping', got %q", string(buf))
	}
}
