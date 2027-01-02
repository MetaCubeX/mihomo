package net

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/sing/common/bufio"
)

// RelayWithHalfCloseTimeout relays both directions while preserving TCP half-close.
// leftToRightEOFTimeout is the idle allowance after the left-to-right copy ends.
// rightToLeftEOFTimeout is the idle allowance after the right-to-left copy ends.
// A non-positive allowance disables cleanup for that direction. Fully open
// connections are not subject to an idle timeout.
func RelayWithHalfCloseTimeout(left, right net.Conn, leftToRightEOFTimeout, rightToLeftEOFTimeout time.Duration) {
	if leftToRightEOFTimeout <= 0 && rightToLeftEOFTimeout <= 0 {
		Relay(left, right)
		return
	}

	var closeOnce sync.Once
	closeBoth := func() {
		closeOnce.Do(func() {
			_ = left.Close()
			_ = right.Close()
		})
	}
	defer closeBoth()

	activity := &relayActivity{start: time.Now()}
	var mu sync.Mutex
	var timer *time.Timer
	completed := 0
	finish := func(timeout time.Duration, err error) {
		if err != nil {
			closeBoth()
		}

		mu.Lock()
		defer mu.Unlock()
		completed++
		if completed == 2 {
			if timer != nil {
				timer.Stop()
			}
			return
		}
		if err != nil || timeout <= 0 {
			return
		}

		halfClosedAt := time.Since(activity.start).Nanoseconds()
		timer = time.AfterFunc(timeout, func() {
			mu.Lock()
			if completed == 2 {
				mu.Unlock()
				return
			}

			lastActivity := activity.last.Load()
			if lastActivity < halfClosedAt {
				lastActivity = halfClosedAt
			}
			idle := time.Since(activity.start).Nanoseconds() - lastActivity
			if idle < timeout.Nanoseconds() {
				timer.Reset(time.Duration(timeout.Nanoseconds() - idle))
				mu.Unlock()
				return
			}
			mu.Unlock()

			closeBoth()
		})
	}

	copyDirection := func(dst, src net.Conn, timeout time.Duration) {
		_, err := bufio.Copy(&relayActivityWriter{Writer: dst, activity: activity}, src)
		if err == nil {
			if timeout > 0 {
				activity.enabled.Store(true)
			}
			err = closeWrite(dst)
		}
		finish(timeout, err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		copyDirection(left, right, rightToLeftEOFTimeout)
	}()
	copyDirection(right, left, leftToRightEOFTimeout)
	<-done
}

type relayActivity struct {
	start   time.Time
	last    atomic.Int64
	enabled atomic.Bool
}

type relayActivityWriter struct {
	io.Writer
	activity *relayActivity
}

// Use sing's counting interface so optimized copies and traffic counters keep working.
func (w *relayActivityWriter) UnwrapWriter() (io.Writer, []CountFunc) {
	return w.Writer, []CountFunc{func(n int64) {
		if n > 0 && w.activity.enabled.Load() {
			w.activity.last.Store(time.Since(w.activity.start).Nanoseconds())
		}
	}}
}
