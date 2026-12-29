package dialer

import (
	"context"
	"sync"
)

var (
	networkMu                 sync.Mutex
	networkCtx, cancelNetwork = context.WithCancel(context.Background())
)

// NetworkContext is canceled when the current default network changes.
// Capture it before dialing so that a change during the dial is not missed.
func NetworkContext() context.Context {
	networkMu.Lock()
	defer networkMu.Unlock()
	return networkCtx
}

// NotifyNetworkChange invalidates only users of the previous network.
func NotifyNetworkChange() {
	networkMu.Lock()
	cancel := cancelNetwork
	networkCtx, cancelNetwork = context.WithCancel(context.Background())
	networkMu.Unlock()
	cancel()
}
