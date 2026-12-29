package scheduler

import "time"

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
