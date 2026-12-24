package outboundgroup

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"

	"github.com/stretchr/testify/require"
)

func TestGroupBase_OnDialFailedWindowExpiryStartsNewWindow(t *testing.T) {
	gb := NewGroupBase(GroupBaseOption{
		Name:           "test-window",
		Type:           C.Fallback,
		TestTimeout:    50, // 50ms window
		MaxFailedTimes: 2,
		EmptyFallback:  adapter.NewProxy(outbound.NewDirect()),
	})

	var triggered atomic.Int32
	triggerCh := make(chan struct{}, 4)
	dialErr := errors.New("i/o timeout")
	onTrigger := func() {
		triggered.Add(1)
		select {
		case triggerCh <- struct{}{}:
		default:
		}
	}

	// Failure #1 opens the first window (count=1).
	gb.onDialFailed(C.Vless, dialErr, onTrigger)
	require.Eventually(t, func() bool {
		gb.failedTestMux.Lock()
		defer gb.failedTestMux.Unlock()
		return gb.failedTimes == 1
	}, time.Second, 2*time.Millisecond)

	// Wait past testTimeout so the first window expires.
	time.Sleep(80 * time.Millisecond)

	// Failure #2 arrives after expiry: it must start a new window at count=1
	// rather than resetting to 0 and swallowing this failure.
	gb.onDialFailed(C.Vless, dialErr, onTrigger)
	require.Eventually(t, func() bool {
		gb.failedTestMux.Lock()
		defer gb.failedTestMux.Unlock()
		return time.Since(gb.failedTime) < 40*time.Millisecond && gb.failedTimes == 1
	}, 200*time.Millisecond, 2*time.Millisecond, "failure after expired window must start a fresh window with failedTimes=1")

	// Failure #3 arrives immediately within the new window: count reaches 2 == MaxFailedTimes
	// and must trigger the health check callback.
	gb.onDialFailed(C.Vless, dialErr, onTrigger)
	select {
	case <-triggerCh:
	case <-time.After(time.Second):
		t.Fatalf("expected health check trigger after 2 failures within fresh window, got %d triggers", triggered.Load())
	}
	require.GreaterOrEqual(t, triggered.Load(), int32(1))
}
