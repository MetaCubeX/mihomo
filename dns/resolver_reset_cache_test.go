package dns

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	D "github.com/miekg/dns"
)

type delayedResetClient struct {
	started chan struct{}
	release chan struct{}
	calls   atomic.Int32
}

func (*delayedResetClient) Address() string  { return "reset.test" }
func (*delayedResetClient) ResetConnection() {}

func (c *delayedResetClient) ExchangeContext(ctx context.Context, m *D.Msg) (*D.Msg, error) {
	call := c.calls.Add(1)
	if call == 1 {
		close(c.started)
		select {
		case <-c.release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	reply := new(D.Msg).SetReply(m)
	reply.Answer = []D.RR{&D.A{
		Hdr: D.RR_Header{Name: m.Question[0].Name, Rrtype: D.TypeA, Class: D.ClassINET, Ttl: 300},
		A:   net.IPv4(192, 0, 2, byte(call)),
	}}
	return reply, nil
}

func TestResetConnectionRejectsStaleCacheWrite(t *testing.T) {
	client := &delayedResetClient{started: make(chan struct{}), release: make(chan struct{})}
	r := &Resolver{main: []dnsClient{client}, cache: Config{}.newCache()}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	m := new(D.Msg).SetQuestion("stale.example.", D.TypeA)
	done := make(chan error, 1)
	go func() {
		_, err := r.ExchangeContext(ctx, m.Copy())
		done <- err
	}()

	select {
	case <-client.started:
	case <-ctx.Done():
		close(client.release)
		t.Fatal("first lookup did not start")
	}
	r.ResetConnection()

	// Force the new lookup to finish before the detached lookup can return.
	fresh, err := r.ExchangeContext(ctx, m.Copy())
	close(client.release)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	cached, err := r.ExchangeContext(ctx, m.Copy())
	if err != nil {
		t.Fatal(err)
	}
	for _, msg := range []*D.Msg{fresh, cached} {
		if msg == nil || len(msg.Answer) != 1 {
			t.Fatalf("expected one A record, got %#v", msg)
		}
		a, ok := msg.Answer[0].(*D.A)
		if !ok || !a.A.Equal(net.IPv4(192, 0, 2, 2)) {
			t.Fatalf("expected the post-reset answer (192.0.2.2), got %v", msg.Answer)
		}
	}
	if got := client.calls.Load(); got != 2 {
		t.Fatalf("got %d client calls, want 2 and a cache hit", got)
	}
}

type resetBarrierClient struct {
	resetStarted chan struct{}
	resetRelease chan struct{}
	callStarted  chan int
	callRelease  []chan struct{}
	calls        atomic.Int32
}

func (*resetBarrierClient) Address() string { return "barrier.test" }
func (c *resetBarrierClient) ResetConnection() {
	close(c.resetStarted)
	<-c.resetRelease
}

func (c *resetBarrierClient) ExchangeContext(_ context.Context, m *D.Msg) (*D.Msg, error) {
	call := int(c.calls.Add(1))
	c.callStarted <- call
	<-c.callRelease[call-1]
	reply := new(D.Msg).SetReply(m)
	reply.Answer = []D.RR{&D.A{
		Hdr: D.RR_Header{Name: m.Question[0].Name, Rrtype: D.TypeA, Class: D.ClassINET, Ttl: 300},
		A:   net.IPv4(192, 0, 2, byte(call)),
	}}
	return reply, nil
}

func TestResetConnectionSeparatesLookupsStartedDuringClientReset(t *testing.T) {
	client := &resetBarrierClient{
		resetStarted: make(chan struct{}),
		resetRelease: make(chan struct{}),
		callStarted:  make(chan int, 3),
		callRelease:  []chan struct{}{make(chan struct{}), make(chan struct{}), make(chan struct{})},
	}
	r := &Resolver{main: []dnsClient{client}, cache: Config{}.newCache()}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	m := new(D.Msg).SetQuestion("reset-barrier.example.", D.TypeA)
	waitCall := func(want int) {
		t.Helper()
		select {
		case call := <-client.callStarted:
			if call != want {
				t.Fatalf("client call = %d, want %d", call, want)
			}
		case <-ctx.Done():
			t.Fatal("client call did not start")
		}
	}
	startLookup := func() <-chan error {
		done := make(chan error, 1)
		go func() {
			_, err := r.ExchangeContext(ctx, m.Copy())
			done <- err
		}()
		return done
	}

	first := startLookup()
	waitCall(1)
	resetDone := make(chan struct{})
	go func() {
		r.ResetConnection()
		close(resetDone)
	}()
	select {
	case <-client.resetStarted:
	case <-ctx.Done():
		t.Fatal("client reset did not start")
	}

	duringReset := startLookup()
	waitCall(2)
	close(client.resetRelease)
	select {
	case <-resetDone:
	case <-ctx.Done():
		t.Fatal("client reset did not finish")
	}

	afterReset := startLookup()
	waitCall(3)
	close(client.callRelease[2])
	waitDone := func(done <-chan error) {
		t.Helper()
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-ctx.Done():
			t.Fatal("lookup did not finish")
		}
	}
	waitDone(afterReset)
	close(client.callRelease[1])
	waitDone(duringReset)
	close(client.callRelease[0])
	waitDone(first)

	cached, err := r.ExchangeContext(ctx, m.Copy())
	if err != nil {
		t.Fatal(err)
	}
	if len(cached.Answer) != 1 {
		t.Fatalf("expected one answer, got %#v", cached.Answer)
	}
	a, ok := cached.Answer[0].(*D.A)
	if !ok || !a.A.Equal(net.IPv4(192, 0, 2, 3)) {
		t.Fatalf("expected post-reset answer (192.0.2.3), got %v", cached.Answer)
	}
	if got := client.calls.Load(); got != 3 {
		t.Fatalf("got %d client calls, want 3 and a cache hit", got)
	}
}

type retryClient struct {
	retryStarted chan struct{}
	retryRelease chan struct{}
	calls        atomic.Int32
}

type notifyingContext struct {
	context.Context
	doneCalled chan struct{}
	once       sync.Once
}

func (c *notifyingContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.doneCalled) })
	return c.Context.Done()
}

func (*retryClient) Address() string  { return "retry.test" }
func (*retryClient) ResetConnection() {}

func (c *retryClient) ExchangeContext(_ context.Context, m *D.Msg) (*D.Msg, error) {
	call := c.calls.Add(1)
	if call == 1 {
		return nil, errors.New("first lookup fails")
	}
	if call == 2 {
		close(c.retryStarted)
		<-c.retryRelease
	}
	reply := new(D.Msg).SetReply(m)
	reply.Answer = []D.RR{&D.A{
		Hdr: D.RR_Header{Name: m.Question[0].Name, Rrtype: D.TypeA, Class: D.ClassINET, Ttl: 300},
		A:   net.IPv4(192, 0, 2, byte(call)),
	}}
	return reply, nil
}

func TestExchangeRetriesFailedLookupAndCachesRetryResult(t *testing.T) {
	client := &retryClient{retryStarted: make(chan struct{}), retryRelease: make(chan struct{})}
	var retryRelease sync.Once
	releaseRetry := func() { retryRelease.Do(func() { close(client.retryRelease) }) }
	defer releaseRetry()
	r := &Resolver{main: []dnsClient{client}, cache: Config{}.newCache()}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	m := new(D.Msg).SetQuestion("retry.example.", D.TypeA)

	if _, err := r.ExchangeContext(ctx, m.Copy()); err == nil {
		t.Fatal("expected the first lookup to fail")
	}
	select {
	case <-client.retryStarted:
	case <-ctx.Done():
		t.Fatal("background retry did not start")
	}

	result := make(chan *D.Msg, 1)
	errs := make(chan error, 1)
	secondCtx := &notifyingContext{Context: ctx, doneCalled: make(chan struct{})}
	go func() {
		msg, err := r.ExchangeContext(secondCtx, m.Copy())
		result <- msg
		errs <- err
	}()
	// Done is evaluated after DoChan registration, proving the caller joined the retry.
	select {
	case <-secondCtx.doneCalled:
	case <-ctx.Done():
		t.Fatal("follow-up did not register with singleflight")
	}
	releaseRetry()
	select {
	case err := <-errs:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("retry result was not shared or cached")
	}
	cached, err := r.ExchangeContext(ctx, m.Copy())
	if err != nil {
		t.Fatalf("cached lookup failed: %v", err)
	}
	for _, msg := range []*D.Msg{<-result, cached} {
		if msg == nil || len(msg.Answer) != 1 {
			t.Fatalf("expected one answer in retry and cached replies, got %#v", msg)
		}
		a, ok := msg.Answer[0].(*D.A)
		if !ok || !a.A.Equal(net.IPv4(192, 0, 2, 2)) {
			t.Fatalf("expected retry answer (192.0.2.2), got %v", msg.Answer)
		}
	}
	if got := client.calls.Load(); got != 2 {
		t.Fatalf("got %d client calls, want 2 including one retry", got)
	}
}

func TestExchangeCoalescesConcurrentSuccessfulLookup(t *testing.T) {
	client := &delayedResetClient{started: make(chan struct{}), release: make(chan struct{})}
	r := &Resolver{main: []dnsClient{client}, cache: Config{}.newCache()}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	m := new(D.Msg).SetQuestion("singleflight.example.", D.TypeA)

	type outcome struct {
		msg *D.Msg
		err error
	}
	firstResult := make(chan outcome, 1)
	go func() {
		msg, err := r.ExchangeContext(ctx, m.Copy())
		firstResult <- outcome{msg: msg, err: err}
	}()

	select {
	case <-client.started:
	case <-ctx.Done():
		t.Fatal("first lookup did not reach the client")
	}

	secondCtx := &notifyingContext{Context: ctx, doneCalled: make(chan struct{})}
	secondResult := make(chan outcome, 1)
	go func() {
		msg, err := r.ExchangeContext(secondCtx, m.Copy())
		secondResult <- outcome{msg: msg, err: err}
	}()

	// exchangeWithoutCache calls Done only after registering this waiter with DoChan.
	select {
	case <-secondCtx.doneCalled:
	case <-ctx.Done():
		t.Fatal("second waiter did not register with DoChan")
	}
	close(client.release)

	for name, result := range map[string]<-chan outcome{
		"first":  firstResult,
		"second": secondResult,
	} {
		select {
		case got := <-result:
			if got.err != nil {
				t.Fatalf("%s waiter failed: %v", name, got.err)
			}
			if got.msg == nil || len(got.msg.Answer) != 1 {
				t.Fatalf("%s waiter got an invalid response: %#v", name, got.msg)
			}
			a, ok := got.msg.Answer[0].(*D.A)
			if !ok || !a.A.Equal(net.IPv4(192, 0, 2, 1)) {
				t.Fatalf("%s waiter got unexpected answer: %v", name, got.msg.Answer)
			}
		case <-ctx.Done():
			t.Fatalf("%s waiter did not finish", name)
		}
	}
	if got := client.calls.Load(); got != 1 {
		t.Fatalf("got %d client calls, want one coalesced lookup", got)
	}
}
