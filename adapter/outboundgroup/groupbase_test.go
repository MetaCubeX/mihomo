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
