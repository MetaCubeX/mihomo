package outboundgroup

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/adapter/provider"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"

	"github.com/stretchr/testify/require"
)

func newTestGroupBase(t *testing.T, maxFailedTimes int) *GroupBase {
	t.Helper()
	proxy := adapter.NewProxy(outbound.NewDirect())
	hc := provider.NewHealthCheck([]C.Proxy{proxy}, "", 5000, 0, true, nil)
	pd, err := provider.NewCompatibleProvider("test-provider", []C.Proxy{proxy}, hc)
	require.NoError(t, err)

	return NewGroupBase(GroupBaseOption{
		Name:           "test-group",
		Type:           C.URLTest,
		TestTimeout:    5000,
		MaxFailedTimes: maxFailedTimes,
		EmptyFallback:  proxy,
		Providers:      []P.ProxyProvider{pd},
	})
}

func TestGroupBaseConcurrentDialFailedAndSuccess(t *testing.T) {
	gb := newTestGroupBase(t, 3)

	var wg sync.WaitGroup
	wrappedCheck := func() {
		gb.healthCheck()
	}

	for i := 0; i < 32; i++ {
		wg.Add(3)
		go func() {
			defer wg.Done()
			gb.onDialFailed(C.Shadowsocks, errors.New("i/o timeout"), func() {
				wrappedCheck()
			})
		}()
		go func() {
			defer wg.Done()
			gb.onDialFailed(C.Shadowsocks, errors.New("connection refused"), func() {
				wrappedCheck()
			})
		}()
		go func() {
			defer wg.Done()
			gb.onDialSuccess()
		}()
	}

	wg.Wait()

	require.Eventually(t, func() bool {
		if gb.failedTesting.Load() {
			return false
		}
		gb.onDialSuccess()
		gb.failedTestMux.Lock()
		times := gb.failedTimes
		gb.failedTestMux.Unlock()
		return times == 0
	}, 2*time.Second, 10*time.Millisecond)
}

func TestGroupBaseMaxFailedTriggersHealthCheckWithoutDeadlock(t *testing.T) {
	gb := newTestGroupBase(t, 2)

	var called atomic.Int32
	fn := func() {
		gb.healthCheck()
		called.Add(1)
	}

	gb.onDialFailed(C.Shadowsocks, errors.New("dial timeout"), fn)
	require.Eventually(t, func() bool {
		gb.failedTestMux.Lock()
		defer gb.failedTestMux.Unlock()
		return gb.failedTimes == 1
	}, 2*time.Second, 5*time.Millisecond)

	gb.onDialFailed(C.Shadowsocks, errors.New("dial timeout"), fn)
	require.Eventually(t, func() bool {
		return called.Load() == 1 && !gb.failedTesting.Load()
	}, 2*time.Second, 5*time.Millisecond)

	gb.failedTestMux.Lock()
	times := gb.failedTimes
	gb.failedTestMux.Unlock()
	require.Equal(t, 0, times)
}

type blockingProvider struct {
	P.ProxyProvider
	started   chan struct{}
	done      chan struct{}
	release   chan struct{}
	startOnce sync.Once
	calls     atomic.Int32
}

func (m *blockingProvider) HealthCheck() {
	m.calls.Add(1)
	m.startOnce.Do(func() { close(m.started) })
	<-m.release
	select {
	case m.done <- struct{}{}:
	default:
	}
}

func TestGroupBaseBlockedHealthCheckDoesNotBacklogFailures(t *testing.T) {
	p := &blockingProvider{
		started: make(chan struct{}),
		done:    make(chan struct{}, 1),
		release: make(chan struct{}),
	}
	gb := NewGroupBase(GroupBaseOption{
		Name:           "test-burst",
		Type:           C.URLTest,
		TestTimeout:    5000,
		MaxFailedTimes: 5,
		Providers:      []P.ProxyProvider{p},
	})
	err := errors.New("upstream offline")

	for i := 0; i < 5; i++ {
		gb.onDialFailed(C.Shadowsocks, err, gb.healthCheck)
	}

	select {
	case <-p.started:
	case <-time.After(3 * time.Second):
		close(p.release)
		t.Fatal("health check did not start")
	}

	for i := 0; i < 512; i++ {
		gb.onDialFailed(C.Shadowsocks, err, gb.healthCheck)
	}

	lockAcquired := make(chan struct{})
	go func() {
		gb.failedTestMux.Lock()
		gb.failedTestMux.Unlock()
		close(lockAcquired)
	}()

	select {
	case <-lockAcquired:
	case <-time.After(500 * time.Millisecond):
		close(p.release)
		t.Fatal("failedTestMux remained blocked while healthCheck was running")
	}

	require.Equal(t, int32(1), p.calls.Load())

	close(p.release)
	select {
	case <-p.done:
	case <-time.After(3 * time.Second):
		t.Fatal("health check did not finish after release")
	}

	require.Eventually(t, func() bool {
		if gb.failedTesting.Load() {
			return false
		}
		gb.failedTestMux.Lock()
		times := gb.failedTimes
		gb.failedTestMux.Unlock()
		return times == 0
	}, 2*time.Second, 10*time.Millisecond)

	time.Sleep(50 * time.Millisecond)
	require.Equal(t, int32(1), p.calls.Load())
}
