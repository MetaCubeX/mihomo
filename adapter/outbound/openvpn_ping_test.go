package outbound

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestOpenVPNPingRestartHonorsExactInterval(t *testing.T) {
	const interval = 120 * time.Millisecond

	start := time.Now()
	var lastRecv atomic.Int64
	lastRecv.Store(start.UnixNano())

	sinceReceive := func() time.Duration {
		return time.Since(time.Unix(0, lastRecv.Load()))
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	timedOut := make(chan time.Time, 1)
	go runOpenVPNPingRestartLoop(ctx, interval, sinceReceive, func(time.Duration) {
		timedOut <- time.Now()
	})

	// Receive one packet shortly after startup. A fixed interval ticker would
	// skip the first tick and wait almost 2*interval (~240ms) to fire.
	time.Sleep(25 * time.Millisecond)
	packetAt := time.Now()
	lastRecv.Store(packetAt.UnixNano())

	select {
	case firedAt := <-timedOut:
		afterLastPacket := firedAt.Sub(packetAt)
		if afterLastPacket < interval-10*time.Millisecond {
			t.Fatalf("ping-restart fired too early: %v < %v", afterLastPacket, interval)
		}
		// Must fire well before 2*interval (old ticker worst-case was ~215ms).
		maxAllowed := interval + 70*time.Millisecond
		if afterLastPacket > maxAllowed {
			t.Fatalf("ping-restart delayed like coarse ticker: %v > %v", afterLastPacket, maxAllowed)
		}
	case <-time.After(3 * interval):
		t.Fatal("ping-restart did not fire")
	}
}

func TestOpenVPNPingLoopHonorsExactIntervalAndDoesNotSpinOnDroppedSend(t *testing.T) {
	const interval = 90 * time.Millisecond

	start := time.Now()
	var lastSend atomic.Int64
	lastSend.Store(start.UnixNano())

	sinceSend := func() time.Duration {
		return time.Since(time.Unix(0, lastSend.Load()))
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sentCh := make(chan time.Time, 4)
	go runOpenVPNPingLoop(ctx, interval, sinceSend, func(context.Context, time.Duration) error {
		// Deliberately do NOT advance lastSend (simulating a dropped UDP ping
		// where client.WritePing returns nil without calling markSend).
		sentCh <- time.Now()
		return nil
	})

	// Record activity shortly after startup; first ping must fire ~interval after
	// activity, not ~2*interval.
	time.Sleep(20 * time.Millisecond)
	activityAt := time.Now()
	lastSend.Store(activityAt.UnixNano())

	var firstPing time.Time
	select {
	case firstPing = <-sentCh:
		afterActivity := firstPing.Sub(activityAt)
		if afterActivity < interval-10*time.Millisecond {
			t.Fatalf("first ping sent too early: %v < %v", afterActivity, interval)
		}
		maxAllowed := interval + 60*time.Millisecond
		if afterActivity > maxAllowed {
			t.Fatalf("first ping delayed like coarse ticker: %v > %v", afterActivity, maxAllowed)
		}
	case <-time.After(3 * interval):
		t.Fatal("first ping was not sent")
	}

	// Because lastSend was not updated, the next ping must still wait one full
	// interval rather than spinning immediately.
	select {
	case secondPing := <-sentCh:
		gap := secondPing.Sub(firstPing)
		if gap < interval-15*time.Millisecond {
			t.Fatalf("ping loop spun after dropped write: gap %v < %v", gap, interval)
		}
	case <-time.After(3 * interval):
		t.Fatal("second ping was not sent")
	}
}
