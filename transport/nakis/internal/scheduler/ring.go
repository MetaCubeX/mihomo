package scheduler

import "time"

type ring[T any] struct {
	items []T
	at    int
	full  bool
}

func newRing[T any](n int) *ring[T] {
	if n < 2 {
		n = 2
	}
	return &ring[T]{items: make([]T, n)}
}

func (r *ring[T]) push(v T) {
	r.items[r.at] = v
	r.at = (r.at + 1) % len(r.items)
	if r.at == 0 {
		r.full = true
	}
}

func (r *ring[T]) len() int {
	if r.full {
		return len(r.items)
	}
	return r.at
}

func (r *ring[T]) each(fn func(T)) {
	n := r.len()
	start := r.at - n
	if start < 0 {
		start += len(r.items)
	}
	for i := 0; i < n; i++ {
		fn(r.items[(start+i)%len(r.items)])
	}
}

func (r *ring[T]) last() (T, bool) {
	var zero T
	n := r.len()
	if n == 0 {
		return zero, false
	}
	i := r.at - 1
	if i < 0 {
		i += len(r.items)
	}
	return r.items[i], true
}

func ewma(old, cur int64, shift int) int64 {
	if old == 0 {
		return cur
	}
	return old + (cur-old)/int64(shift)
}

func durationEWMA(old, cur time.Duration, shift int) time.Duration {
	if old == 0 {
		return cur
	}
	return time.Duration(ewma(int64(old), int64(cur), shift))
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func clampDur(v, lo, hi time.Duration) time.Duration {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func medianDur(v []time.Duration) time.Duration {
	if len(v) == 0 {
		return 0
	}
	for i := 1; i < len(v); i++ {
		x := v[i]
		j := i - 1
		for j >= 0 && v[j] > x {
			v[j+1] = v[j]
			j--
		}
		v[j+1] = x
	}
	return v[len(v)/2]
}
