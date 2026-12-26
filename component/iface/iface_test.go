package iface

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestNetworkChangeCallback(t *testing.T) {
	called := make(chan struct{}, 2)
	closer := RegisterNetworkChangeCallback(func() {
		called <- struct{}{}
	})

	NotifyNetworkChange()
	select {
	case <-called:
	case <-time.After(time.Second):
		t.Fatal("network change callback was not invoked")
	}

	// Closing must unregister cleanly and be idempotent.
	if err := closer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := closer.Close(); err != nil {
		t.Fatal(err)
	}

	NotifyNetworkChange()
	select {
	case <-called:
		t.Fatal("unregistered network change callback was still invoked")
	case <-time.After(50 * time.Millisecond):
	}
}

func TestNetworkChangeCallbackNilAndConcurrent(t *testing.T) {
	if err := RegisterNetworkChangeCallback(nil).Close(); err != nil {
		t.Fatal(err)
	}

	var count atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := RegisterNetworkChangeCallback(func() {
				count.Add(1)
			})
			NotifyNetworkChange()
			_ = c.Close()
		}()
	}
	wg.Wait()
}
