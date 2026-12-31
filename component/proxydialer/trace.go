package proxydialer

import (
	"context"
	"sync"

	N "github.com/metacubex/mihomo/common/net"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/tunnel/statistic"
)

type traceKey struct{}

// Trace belongs to one outbound dial, never to the shared adapter or group.
type Trace struct {
	name      string
	mu        sync.Mutex
	network   C.NetWork
	hops      []C.DialerHop
	ambiguous bool
}

// WithTrace isolates nested dialer-proxy selections and leaves ordinary dials alone.
func WithTrace(ctx context.Context, name string) (context.Context, *Trace) {
	if name == "" {
		return ctx, nil
	}
	trace := &Trace{name: name}
	return context.WithValue(ctx, traceKey{}, trace), trace
}

// recordHop takes the result of the actual dial, without reselecting a group
// member. A UDP dial may return a bound connection wrapping the tracker.
func recordHop(ctx context.Context, name string, conn any) {
	trace, _ := ctx.Value(traceKey{}).(*Trace)
	if trace == nil || trace.name != name {
		return
	}
	tracker, ok := N.FindUpstream[statistic.Tracker](conn, nil)
	if !ok {
		return
	}
	info := tracker.Info()
	network := info.Metadata.NetWork

	trace.mu.Lock()
	defer trace.mu.Unlock()
	// SOCKS5 UDP uses both a TCP control connection and a UDP data path.
	// Multiple successful dials of the same kind cannot be assigned reliably.
	if len(trace.hops) > 0 {
		if trace.network == network {
			trace.ambiguous = true
			return
		}
		if trace.network == C.UDP {
			return
		}
	}
	trace.network = network
	trace.ambiguous = false
	trace.hops = dialerHops(tracker)
}

// dialerHops extends a nested path without changing the published inner connection.
func dialerHops(tracker statistic.Tracker) []C.DialerHop {
	info := tracker.Info()
	inner := info.Metadata.DialerChains
	hops := make([]C.DialerHop, len(inner)+1)
	copy(hops, inner)
	hops[len(inner)] = C.DialerHop{
		ID:             tracker.ID(),
		Chains:         info.Chain,
		ProviderChains: info.ProviderChain,
	}
	return hops
}

// Chains returns the established path in entry-to-exit order. For a reused
// transport or competing dials, only trust a matching tracker on the returned
// connection itself. Never guess from a group's current selection.
func (t *Trace) Chains(conn any) []C.DialerHop {
	t.mu.Lock()
	hops, ambiguous := t.hops, t.ambiguous
	t.mu.Unlock()
	if !ambiguous && len(hops) > 0 {
		return hops
	}
	tracker, ok := N.FindUpstream(conn, func(candidate statistic.Tracker) bool {
		info := candidate.Info()
		// Group names are appended after the selected outbound.
		return info.Metadata.Type == C.INNER && len(info.Chain) > 0 && info.Chain[len(info.Chain)-1] == t.name
	})
	if !ok {
		return nil
	}
	return dialerHops(tracker)
}
