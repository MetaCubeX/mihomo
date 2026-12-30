package outboundgroup

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"

	"github.com/stretchr/testify/require"
)

// slowNode fails every dial with err, or connects when err is nil.
type slowNode struct {
	C.Proxy
	name string
	typ  C.AdapterType
	err  error
	dead atomic.Bool
}

type slowConn struct{ C.Conn }

func (slowConn) AppendToChains(C.ProxyAdapter) {}

func (n *slowNode) Name() string                      { return n.name }
func (n *slowNode) Type() C.AdapterType               { return n.typ }
func (n *slowNode) AliveForTestUrl(string) bool       { return !n.dead.Load() }
func (n *slowNode) LastDelayForTestUrl(string) uint16 { return 100 }
func (n *slowNode) DialContext(context.Context, *C.Metadata) (C.Conn, error) {
	if n.err != nil {
		return nil, n.err
	}
	return slowConn{}, nil
}

// slowNodes counts the health checks, which find the nodes with an error dead.
type slowNodes struct {
	P.ProxyProvider
	proxies []C.Proxy
	checks  atomic.Int32
}

func (p *slowNodes) Name() string               { return "nodes" }
func (p *slowNodes) Version() uint32            { return 1 }
func (p *slowNodes) Proxies() []C.Proxy         { return p.proxies }
func (p *slowNodes) Touch()                     {}
func (p *slowNodes) VehicleType() P.VehicleType { return P.Inline }
func (p *slowNodes) HealthCheck() {
	for _, proxy := range p.proxies {
		node := proxy.(*slowNode)
		node.dead.Store(node.err != nil)
	}
	p.checks.Add(1)
}

// slowTimeout is the timeout of the groups here, short to keep the tests fast.
const slowTimeout = 20 * time.Millisecond

// forEachSlowGroup runs a test on every group with a health check.
func forEachSlowGroup(t *testing.T, nodes func() []*slowNode, run func(t *testing.T, g C.ProxyAdapter, p *slowNodes)) {
	for _, name := range []string{"fallback", "url-test", "load-balance"} {
		t.Run(name, func(t *testing.T) {
			p := &slowNodes{}
			for _, node := range nodes() {
				p.proxies = append(p.proxies, node)
			}
			option := GroupCommonOption{Name: "group", URL: testUrl, TestTimeout: int(slowTimeout.Milliseconds()), MaxFailedTimes: 5}
			providers := []P.ProxyProvider{p}
			var g C.ProxyAdapter
			var err error
			switch name {
			case "fallback":
				g, err = NewFallback(option, FallbackOption{}, p.proxies[0], providers)
			case "url-test":
				g, err = NewURLTest(option, URLTestOption{}, p.proxies[0], providers)
			case "load-balance":
				g, err = NewLoadBalance(option, LoadBalanceOption{Strategy: "round-robin"}, p.proxies[0], providers)
			}
			require.NoError(t, err)
			run(t, g, p)
		})
	}
}

func dialTCP(g C.ProxyAdapter) error {
	_, err := g.DialContext(context.Background(), &C.Metadata{NetWork: C.TCP})
	return err
}

func TestSlowFailuresLeaveADeadNode(t *testing.T) {
	nodes := func() []*slowNode {
		return []*slowNode{{name: "dead", typ: C.Vless, err: context.DeadlineExceeded}}
	}
	forEachSlowGroup(t, nodes, func(t *testing.T, g C.ProxyAdapter, p *slowNodes) {
		require.Error(t, dialTCP(g))
		time.Sleep(2 * slowTimeout)
		require.EqualValues(t, 0, p.checks.Load())
		require.Error(t, dialTCP(g))
		require.Eventually(t, func() bool { return p.checks.Load() == 1 }, 5*time.Second, time.Millisecond)
	})
}

func TestFallbackMovesToItsSpareAfterSlowFailures(t *testing.T) {
	p := &slowNodes{proxies: []C.Proxy{
		&slowNode{name: "dead", typ: C.Vless, err: context.DeadlineExceeded},
		&slowNode{name: "spare", typ: C.Vless},
	}}
	g, err := NewFallback(GroupCommonOption{Name: "group", URL: testUrl, TestTimeout: int(slowTimeout.Milliseconds()), MaxFailedTimes: 5},
		FallbackOption{}, p.proxies[0], []P.ProxyProvider{p})
	require.NoError(t, err)
	require.Error(t, dialTCP(g))
	time.Sleep(2 * slowTimeout)
	require.Error(t, dialTCP(g))
	require.Eventually(t, func() bool { return p.checks.Load() == 1 }, 5*time.Second, time.Millisecond)
	require.NoError(t, dialTCP(g))
	require.Equal(t, "spare", g.Now())
}

func TestCanceledAndDirectDialsAreNotSlowFailures(t *testing.T) {
	for _, tt := range []struct {
		name string
		typ  C.AdapterType
		err  error
	}{
		{"canceled", C.Vless, context.Canceled},
		{"direct", C.Direct, context.DeadlineExceeded},
	} {
		t.Run(tt.name, func(t *testing.T) {
			nodes := func() []*slowNode { return []*slowNode{{name: "node", typ: tt.typ, err: tt.err}} }
			forEachSlowGroup(t, nodes, func(t *testing.T, g C.ProxyAdapter, p *slowNodes) {
				for i := 0; i < 3; i++ {
					require.Error(t, dialTCP(g))
					time.Sleep(2 * slowTimeout)
				}
				require.EqualValues(t, 0, p.checks.Load())
			})
		})
	}
}

func TestSlowFailureRuns(t *testing.T) {
	const window = 5 * time.Second
	for _, tt := range []struct {
		name  string
		pause time.Duration
		times int
		tests int
	}{
		{"within the window", 4 * time.Second, 2, 0},
		{"past the window", 7 * time.Second, 2, 1},
		{"too far apart", 11 * time.Second, 5, 0},
		{"a long outage: at failure 2, then after every 5", 7 * time.Second, 12, 3},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var s slowFailures
			node := &slowNode{name: "node"}
			now := time.Now()
			tests := 0
			for i := 0; i < tt.times; i++ {
				if s.failed(node, now, window, 5, false) {
					tests++
				}
				now = now.Add(tt.pause)
			}
			require.Equal(t, tt.tests, tests)
		})
	}
}

func TestAConnectionEndsTheRun(t *testing.T) {
	var s slowFailures
	node := &slowNode{name: "node"}
	now := time.Now()
	require.False(t, s.failed(node, now, 5*time.Second, 5, false))
	s.connected(node, now)
	require.False(t, s.failed(node, now.Add(7*time.Second), 5*time.Second, 5, false))
}

func TestAFailureDuringATestCountsAfterIt(t *testing.T) {
	const window = 5 * time.Second
	var s slowFailures
	node := &slowNode{name: "node"}
	now := time.Now()
	require.False(t, s.failed(node, now, window, 5, false))
	require.False(t, s.failed(node, now.Add(7*time.Second), window, 5, true))
	require.True(t, s.failed(node, now.Add(14*time.Second), window, 5, false))
}

func TestAConnectionDropsTheRunsThatAreOver(t *testing.T) {
	var s slowFailures
	now := time.Now()
	s.failed(&slowNode{name: "replaced"}, now, 5*time.Second, 5, false)
	s.connected(&slowNode{name: "new"}, now.Add(slowFailureGap+time.Second))
	require.Empty(t, s.runs)
}
