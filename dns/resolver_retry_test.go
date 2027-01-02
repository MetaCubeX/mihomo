package dns

import (
	"context"
	"fmt"
	"os"
	"sync/atomic"
	"testing"
	"time"

	D "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

type timeoutClient struct {
	calls atomic.Int32
	first error
	retry func(*D.Msg) (*D.Msg, error)
}

func (*timeoutClient) Address() string  { return "test" }
func (*timeoutClient) ResetConnection() {}
func (c *timeoutClient) ExchangeContext(_ context.Context, m *D.Msg) (*D.Msg, error) {
	if c.calls.Add(1) == 1 {
		return nil, c.first
	}
	return c.retry(m)
}

func TestWaitForTimeoutRetry(t *testing.T) {
	for _, first := range []error{context.DeadlineExceeded, os.ErrDeadlineExceeded} {
		client := &timeoutClient{first: fmt.Errorf("first lookup: %w", first), retry: func(m *D.Msg) (*D.Msg, error) {
			return new(D.Msg).SetReply(m), nil
		}}
		r := NewResolverFromClient(client)
		r.waitForTimeoutRetry = true
		query := new(D.Msg).SetQuestion("example.org.", D.TypeA)
		answer, err := r.ExchangeContext(context.Background(), query)
		require.NoError(t, err)
		require.True(t, answer.Response)
		require.EqualValues(t, 2, client.calls.Load())
	}
}

func TestCancelTimeoutRetry(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	stop := make(chan struct{})
	defer close(stop)
	client := &timeoutClient{first: context.DeadlineExceeded, retry: func(*D.Msg) (*D.Msg, error) {
		cancel()
		<-stop
		return nil, context.DeadlineExceeded
	}}
	r := NewResolverFromClient(client)
	r.waitForTimeoutRetry = true
	_, err := r.ExchangeContext(ctx, new(D.Msg).SetQuestion("example.org.", D.TypeA))
	require.ErrorIs(t, err, context.Canceled)
}
