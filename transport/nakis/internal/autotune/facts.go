package autotune

import (
	"sync"
	"time"
)

type Estimator struct {
	mu       sync.Mutex
	rttLong  time.Duration
	rttShort time.Duration
	rttMin   time.Duration
	rttVar   time.Duration
	queue    time.Duration
	goodput  float64
	stall    float64
	small    float64
	timeout  float64
	failures int
	success  int
	last     time.Time
	samples  int
}

func (e *Estimator) Observe(s Sample) Facts {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.samples++
	if s.RTT > 0 {
		if e.rttLong == 0 {
			e.rttLong, e.rttShort, e.rttMin = s.RTT, s.RTT, s.RTT
		} else {
			e.rttLong = e.rttLong + (s.RTT-e.rttLong)/4
			e.rttShort = e.rttShort + (s.RTT-e.rttShort)/2
			if s.RTT < e.rttMin {
				e.rttMin = s.RTT
			}
			d := s.RTT - e.rttShort
			if d < 0 {
				d = -d
			}
			e.rttVar = e.rttVar + (d-e.rttVar)/4
		}
	}
	ref := e.rttLong
	if ref <= 0 {
		ref = 50 * time.Millisecond
	}
	if s.Success && s.Bytes > 0 && s.Took > 0 {
		e.goodput = fEWMA(e.goodput, float64(s.Bytes)/s.Took.Seconds(), 4)
	}
	q := 0
	if s.QueueBytes > 0 {
		rate := e.goodput
		if s.Success && s.Bytes > 0 && s.Took > 0 {
			rate = float64(s.Bytes) / s.Took.Seconds()
		}
		if rate < 1 {
			rate = 64 << 10
		}
		q = int(float64(s.QueueBytes) / rate * float64(time.Second))
	}
	e.queue = durEWMA(e.queue, time.Duration(q), 4)
	st := 0.0
	if s.Took > ref*2 {
		st = 1
	} else if s.Took > ref {
		st = 0.5
	}
	e.stall = fEWMA(e.stall, st, 4)
	sm := 0.0
	if s.Small > 0 || (s.Bytes > 0 && s.Bytes <= 1200) {
		sm = 1
	}
	e.small = fEWMA(e.small, sm, 16)
	t := 0.0
	if s.Success {
		e.success++
		e.failures = 0
	} else {
		e.failures++
		t = 1
	}
	e.timeout = fEWMA(e.timeout, t, 2)
	if !s.Now.IsZero() {
		e.last = s.Now
	}
	return Facts{
		RTT: e.rttLong, RTTShort: e.rttShort, RTTVar: e.rttVar, RTTMin: e.rttMin,
		Queue: e.queue, Goodput: e.goodput, Stall: e.stall, Small: e.small,
		Timeout: e.timeout, Failures: e.failures, Successes: e.success,
		LastNeeded: e.samples < 3, At: e.last,
	}
}

func (e *Estimator) Reset() {
	e.mu.Lock()
	*e = Estimator{}
	e.mu.Unlock()
}

func fEWMA(old, cur float64, shift int) float64 {
	if old == 0 {
		return cur
	}
	return old + (cur-old)/float64(shift)
}

func durEWMA(old, cur time.Duration, shift int) time.Duration {
	if old == 0 {
		return cur
	}
	return old + (cur-old)/time.Duration(shift)
}

func min[T ~int | ~int64 | ~uint | ~uint64 | ~float64](a T, rest ...T) T {
	for _, b := range rest {
		if b < a {
			a = b
		}
	}
	return a
}

func max[T ~int | ~int64 | ~uint | ~uint64 | ~float64](a T, rest ...T) T {
	for _, b := range rest {
		if b > a {
			a = b
		}
	}
	return a
}
