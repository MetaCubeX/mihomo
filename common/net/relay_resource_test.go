package net

import (
	"os"
	"runtime"
	"strconv"
	"testing"
	"time"
)

// TestRelayHalfCloseResourceObservation is an opt-in diagnostic, not an RSS
// threshold test. It compares retained idle relays with cleanup disabled and
// enabled; allocator and OS accounting may keep memory after resources close.
// Run with MIHOMO_HALF_CLOSE_STRESS=1 go test ./common/net -run
// '^TestRelayHalfCloseResourceObservation$' -count=1 -v -timeout=90s.
func TestRelayHalfCloseResourceObservation(t *testing.T) {
	if os.Getenv("MIHOMO_HALF_CLOSE_STRESS") != "1" {
		t.Skip("set MIHOMO_HALF_CLOSE_STRESS=1 to run the loopback resource diagnostic")
	}
	const sessions = 64
	const idle = 2 * time.Second
	for round := 1; round <= 2; round++ {
		for _, enabled := range []bool{false, true} {
			name := "disabled"
			if enabled {
				name = "enabled"
			}
			t.Run(name+"_round_"+strconv.Itoa(round), func(t *testing.T) {
				observeRelayResources(t, sessions, idle, enabled)
			})
		}
	}
}

type relayResourceSample struct {
	goroutines int
	fds        int
	heap       uint64
}

func sampleRelayResources() relayResourceSample {
	runtime.GC()
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	s := relayResourceSample{goroutines: runtime.NumGoroutine(), fds: -1, heap: stats.HeapAlloc}
	for _, dir := range []string{"/proc/self/fd", "/dev/fd"} {
		if entries, err := os.ReadDir(dir); err == nil {
			s.fds = len(entries)
			break
		}
	}
	return s
}

func observeRelayResources(t *testing.T, sessions int, idle time.Duration, enabled bool) {
	t.Helper()
	type endpoints struct {
		left, right, relayLeft, relayRight interface{ Close() error }
		done                               <-chan struct{}
	}
	var endpointsList []endpoints
	defer func() {
		for _, item := range endpointsList {
			item.left.Close()
			item.right.Close()
			item.relayLeft.Close()
			item.relayRight.Close()
		}
		for _, item := range endpointsList {
			select {
			case <-item.done:
			case <-time.After(5 * time.Second):
				t.Error("relay did not exit after cleanup")
			}
		}
	}()
	baseline := sampleRelayResources()
	for i := 0; i < sessions; i++ {
		left, relayLeft := relayTCPPair(t)
		right, relayRight := relayTCPPair(t)
		done := make(chan struct{})
		timeout := time.Duration(0)
		if enabled {
			timeout = idle
		}
		go func() {
			defer close(done)
			RelayWithHalfCloseTimeout(relayLeft, relayRight, timeout, 0)
		}()
		endpointsList = append(endpointsList, endpoints{left, right, relayLeft, relayRight, done})
		if err := left.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		requireRelayEOF(t, right)
	}
	before := sampleRelayResources()
	// Give all timers time to expire, including those started last. Disabled
	// relays must still be open, showing what this synthetic workload retains.
	time.Sleep(idle + time.Second)
	stopped := 0
	for _, item := range endpointsList {
		select {
		case <-item.done:
			stopped++
		default:
		}
	}
	after := sampleRelayResources()
	t.Logf("enabled=%t sessions=%d stopped=%d baseline={goroutines:%d fds:%d heap:%d} halfclosed={goroutines:%d fds:%d heap:%d} after={goroutines:%d fds:%d heap:%d} heap_unit=bytes fds=-1_if_unavailable", enabled, sessions, stopped, baseline.goroutines, baseline.fds, baseline.heap, before.goroutines, before.fds, before.heap, after.goroutines, after.fds, after.heap)
	if enabled && stopped != sessions {
		t.Fatalf("expected %d expired relays, got %d", sessions, stopped)
	}
	if !enabled && stopped != 0 {
		t.Fatalf("disabled cleanup unexpectedly stopped %d relays", stopped)
	}
}
