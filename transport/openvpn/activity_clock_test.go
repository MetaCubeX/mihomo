package openvpn

import (
	"sync"
	"testing"
	"time"
)

func TestClientActivityClockAcrossSimulatedSleep(t *testing.T) {
	var mu sync.Mutex
	current := activityStamp{
		mono: time.Hour,
		wall: time.Date(2026, 12, 18, 1, 0, 0, 0, time.UTC).UnixNano(),
	}

	c := &Client{
		activityNow: func() activityStamp {
			mu.Lock()
			defer mu.Unlock()
			return current
		},
	}
	c.markSend()
	c.markReceive()

	// Normal awake progression: both monotonic and wall advance 10s.
	mu.Lock()
	current.mono += 10 * time.Second
	current.wall += int64(10 * time.Second)
	mu.Unlock()

	if got := c.SinceReceive(); got != 10*time.Second {
		t.Fatalf("awake SinceReceive() = %v, want 10s", got)
	}
	if got := c.SinceSend(); got != 10*time.Second {
		t.Fatalf("awake SinceSend() = %v, want 10s", got)
	}

	// Simulate OS sleep (e.g. macOS Deep Idle): monotonic clock freezes while
	// wall clock advances 5 minutes.
	mu.Lock()
	current.wall += int64(5 * time.Minute)
	mu.Unlock()

	want := 5*time.Minute + 10*time.Second
	if got := c.SinceReceive(); got != want {
		t.Fatalf("post-sleep SinceReceive() = %v, want %v", got, want)
	}
	if got := c.SinceSend(); got != want {
		t.Fatalf("post-sleep SinceSend() = %v, want %v", got, want)
	}

	// Receiving a packet after wake resets both timestamps cleanly.
	c.markReceive()
	if got := c.SinceReceive(); got != 0 {
		t.Fatalf("after markReceive() SinceReceive() = %v, want 0", got)
	}
}

func TestClientActivityClockIgnoresBackwardWallJump(t *testing.T) {
	var mu sync.Mutex
	current := activityStamp{
		mono: time.Hour,
		wall: time.Date(2026, 12, 18, 1, 0, 0, 0, time.UTC).UnixNano(),
	}

	c := &Client{
		activityNow: func() activityStamp {
			mu.Lock()
			defer mu.Unlock()
			return current
		},
	}
	c.markReceive()

	// Simulate NTP stepping wall clock backwards by 10 minutes while monotonic
	// clock advances 25s.
	mu.Lock()
	current.mono += 25 * time.Second
	current.wall -= int64(10 * time.Minute)
	mu.Unlock()

	if got := c.SinceReceive(); got != 25*time.Second {
		t.Fatalf("backward wall jump SinceReceive() = %v, want 25s", got)
	}
}

func TestClientActivityClockConcurrent(t *testing.T) {
	c := &Client{}
	c.markSend()
	c.markReceive()

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				c.markSend()
				c.markReceive()
				if d := c.SinceSend(); d < 0 {
					t.Errorf("negative SinceSend: %v", d)
				}
				if d := c.SinceReceive(); d < 0 {
					t.Errorf("negative SinceReceive: %v", d)
				}
			}
		}()
	}
	wg.Wait()
}
