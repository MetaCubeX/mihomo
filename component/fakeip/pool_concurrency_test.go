package fakeip

import (
	"fmt"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestPool_ConcurrentFlushAndLookup(t *testing.T) {
	pool, err := New(Options{
		IPNet: netip.MustParsePrefix("198.18.0.0/24"),
		Size:  64,
	})
	require.NoError(t, err)

	var wg sync.WaitGroup
	stop := make(chan struct{})

	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				ip := pool.Lookup(fmt.Sprintf("host-%d-%d.example.com", id, i%32))
				_, _ = pool.LookBack(ip)
				_ = pool.Exist(ip)
			}
		}(g)
	}

	for i := 0; i < 40; i++ {
		require.NoError(t, pool.FlushFakeIP())
	}
	close(stop)
	wg.Wait()
}

func TestPool_ConcurrentStoreStateAndLookup(t *testing.T) {
	pool, tempfile, err := createCachefileStore(Options{
		IPNet: netip.MustParsePrefix("198.18.0.0/24"),
		Size:  64,
	})
	require.NoError(t, err)
	defer os.Remove(tempfile)

	var wg sync.WaitGroup
	stop := make(chan struct{})

	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			_ = pool.Lookup(fmt.Sprintf("persist-%d.example.com", i%64))
		}
	}()

	for i := 0; i < 30; i++ {
		pool.StoreState()
	}
	close(stop)
	wg.Wait()
}

func TestPool_CloneFromNoSelfOrABBADeadlock(t *testing.T) {
	p1, err := New(Options{IPNet: netip.MustParsePrefix("198.18.0.0/24"), Size: 64})
	require.NoError(t, err)
	p2, err := New(Options{IPNet: netip.MustParsePrefix("198.18.0.0/24"), Size: 64})
	require.NoError(t, err)

	p1.Lookup("a.example.com")
	p2.Lookup("b.example.com")

	// Self-clone must not deadlock.
	doneSelf := make(chan struct{})
	go func() {
		p1.CloneFrom(p1)
		close(doneSelf)
	}()
	select {
	case <-doneSelf:
	case <-time.After(time.Second):
		t.Fatal("CloneFrom(self) deadlocked")
	}

	// Bidirectional concurrent CloneFrom must not AB-BA deadlock.
	doneABBA := make(chan struct{})
	go func() {
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				p1.CloneFrom(p2)
			}
		}()
		go func() {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				p2.CloneFrom(p1)
			}
		}()
		wg.Wait()
		close(doneABBA)
	}()
	select {
	case <-doneABBA:
	case <-time.After(3 * time.Second):
		t.Fatal("concurrent bidirectional CloneFrom deadlocked (AB-BA)")
	}
}
