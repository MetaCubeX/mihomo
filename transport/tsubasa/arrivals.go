package tsubasa

import (
	"sort"
	"time"
)

const (
	orderHistory = 4096
	lateWindow   = 512
)

// Track the first arrival above each gap. A late packet measures the wait
// needed for reordering, independently for the path and the whole session.
type arrivalMark struct {
	number uint64
	at     time.Time
}

type arrivalOrder struct {
	marks           []arrivalMark
	passed          int
	below, gap      uint64
	count           int
	delay, previous time.Duration
}

func (o *arrivalOrder) wait() time.Duration { return max(o.delay, o.previous) }

func (o *arrivalOrder) add(n uint64, now time.Time) {
	o.count++
	if o.count == lateWindow {
		o.count, o.previous, o.delay = 0, o.delay, 0
	}
	if len(o.marks) > 0 && n <= o.marks[len(o.marks)-1].number {
		i := sort.Search(len(o.marks), func(i int) bool { return o.marks[i].number > n })
		if i < len(o.marks) {
			o.delay = max(o.delay, now.Sub(o.marks[i].at))
		}
		return
	}
	o.marks = append(o.marks, arrivalMark{n, now})
	if len(o.marks) == 2*orderHistory {
		o.advance(o.marks[orderHistory-1].number + 1)
		o.passed -= orderHistory
		o.marks = o.marks[:copy(o.marks, o.marks[orderHistory:])]
	}
}

func (o *arrivalOrder) advance(below uint64) {
	o.below = max(o.below, below)
	for o.passed < len(o.marks) && o.marks[o.passed].number < o.below {
		o.passed++
	}
}

// expire reports a path gap as soon as it passes the reordering window.
func (o *arrivalOrder) expire(now time.Time, wait time.Duration) bool {
	for o.passed < len(o.marks) && now.Sub(o.marks[o.passed].at) >= wait {
		o.below = o.marks[o.passed].number + 1
		o.passed++
	}
	if o.gap == 0 || o.gap >= o.below {
		return false
	}
	o.gap = 0
	return true
}

func (o *arrivalOrder) due(wait time.Duration) time.Time {
	if o.passed < len(o.marks) {
		return o.marks[o.passed].at.Add(wait)
	}
	return time.Time{}
}

// Distinguish wire arrivals from packets reconstructed by FEC. Both
// advance receiver.next, but only wire arrivals measure runs of loss.
type arrivals struct {
	all              arrivalOrder
	by               [maxPaths]*arrivalOrder
	largest, settled uint64
	wait             time.Duration
	open             int
	present          [4 * orderHistory / 64]uint64

	total, lost         uint64
	afterLoss, repeated float64
	lastLost            bool
}

func (a *arrivals) add(path byte, number uint64, now time.Time, fresh, gap bool, trip time.Duration) bool {
	if a.settled == 0 {
		a.settled = 1
	}
	old := a.largest
	if number >= a.settled {
		if number-a.settled >= 4*orderHistory {
			a.advance(number - orderHistory)
		}
		bits := &a.present[(number/64)%uint64(len(a.present))]
		mask := uint64(1) << (number % 64)
		if *bits&mask == 0 {
			*bits |= mask
			if number > old {
				a.open += int(number - max(old+1, a.settled))
			} else {
				a.open--
			}
			a.all.add(number, now)
			a.advance(a.all.below)
		}
	} else if fresh {
		a.all.add(number, now)
	}
	a.largest = max(old, number)
	o := a.by[path]
	if o == nil {
		o = new(arrivalOrder)
		a.by[path] = o
	}
	o.add(number, now)
	if gap && number >= o.below {
		o.gap = number
	}
	if number > old || gap {
		return a.settle(now, trip)
	}
	return number < a.settled
}

func (a *arrivals) advance(to uint64) bool {
	a.settled = max(a.settled, 1)
	if to <= a.settled {
		return false
	}
	before := a.lost
	a.total += to - a.settled
	end := min(a.largest+1, to)
	for n := a.settled; n < end; n++ {
		bits := &a.present[(n/64)%uint64(len(a.present))]
		bit := uint64(1) << (n % 64)
		lost := *bits&bit == 0
		*bits &^= bit
		if a.lastLost {
			a.afterLoss++
			if lost {
				a.repeated++
			}
			if a.afterLoss >= 128 {
				a.afterLoss /= 2
				a.repeated /= 2
			}
		}
		if lost {
			a.lost++
			a.open--
		}
		a.lastLost = lost
	}
	if end < to {
		a.lost += to - end
	}
	a.settled = to
	a.all.advance(to)
	return a.lost != before
}

// With multiple paths active in the last RTT, wait at least one RTT
// for reordering unless every active path has passed the packet.
func (a *arrivals) settle(now time.Time, trip time.Duration) bool {
	cutoff := now.Add(-trip)
	common := a.largest + 1
	var active int
	var report bool
	for id := range a.by {
		path := a.by[id]
		if path == nil {
			continue
		}
		if path.expire(now, path.wait()) {
			report = true
		}
		if path.marks[len(path.marks)-1].at.After(cutoff) {
			common = min(common, path.below)
			active++
		}
	}
	a.wait = a.all.wait()
	if active >= 2 {
		a.wait = max(a.wait, trip)
		a.all.advance(common)
	}
	a.all.expire(now, a.wait)
	return a.advance(a.all.below) || report
}

func (a *arrivals) deadline() (due time.Time) {
	if a.open > 0 {
		due = a.all.due(a.wait)
	}
	for _, o := range a.by {
		if o != nil && o.gap != 0 {
			if d := o.due(o.wait()); due.IsZero() || !d.IsZero() && d.Before(due) {
				due = d
			}
		}
	}
	return
}

func (a *arrivals) consecutive() float64 {
	if a.total == 0 || a.lost == 0 {
		return 0
	}
	loss := float64(a.lost) / float64(a.total)
	return max(loss, (a.repeated+8*loss)/(a.afterLoss+8))
}
