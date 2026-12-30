package tsubasa

import (
	"math/bits"
	"sort"
	"time"
)

const (
	orderHistory = 4096
	lateWindow   = 512
)

type arrivalMark struct {
	number uint64
	at     time.Time
}

// Two generations of record highs track when gaps opened and when they
// expire. Retiring a generation moves the cursor without copying timestamps.
type arrivalOrder struct {
	older, recent []arrivalMark
	passed        int
	below, gap    uint64
	late          delayWindow
}

func (o *arrivalOrder) wait() time.Duration { return max(o.late.recent, o.late.previous) }

func (o *arrivalOrder) mark(i int) *arrivalMark {
	if i < len(o.older) {
		return &o.older[i]
	}
	return &o.recent[i-len(o.older)]
}

func (o *arrivalOrder) add(n uint64, now time.Time) {
	o.late.advance()
	count := len(o.older) + len(o.recent)
	if count > 0 && o.mark(count-1).number >= n {
		// The first larger number is the best evidence of how long a
		// receiver should have waited. A repeated high adds no evidence.
		i := sort.Search(count, func(i int) bool { return o.mark(i).number > n })
		if i < count {
			o.late.recent = max(o.late.recent, now.Sub(o.mark(i).at))
		}
		return
	}
	if o.recent == nil && o.older != nil {
		o.recent = make([]arrivalMark, 0, orderHistory)
	}
	o.recent = append(o.recent, arrivalMark{n, now})
	if len(o.recent) == orderHistory {
		if len(o.older) > 0 {
			o.below = max(o.below, o.older[len(o.older)-1].number+1)
			o.passed = max(0, o.passed-len(o.older))
		}
		o.older, o.recent = o.recent, o.older[:0]
	}
}

func (o *arrivalOrder) advance(below uint64) {
	o.below = max(o.below, below)
	for o.passed < len(o.older)+len(o.recent) && o.mark(o.passed).number < o.below {
		o.passed++
	}
}

func (o *arrivalOrder) expire(now time.Time, wait time.Duration) {
	cutoff := now
	if wait > 0 {
		cutoff = now.Add(-wait)
	}
	for o.passed < len(o.older)+len(o.recent) {
		m := o.mark(o.passed)
		if m.at.After(cutoff) {
			break
		}
		o.below = m.number + 1
		o.passed++
	}
}

func (o *arrivalOrder) due(wait time.Duration) time.Time {
	if o.passed == len(o.older)+len(o.recent) {
		return time.Time{}
	}
	return o.mark(o.passed).at.Add(wait)
}

// Only packets observed on the wire contribute to loss statistics. Packets
// recovered by FEC can advance receiver.next independently of settled.
type arrivals struct {
	all              arrivalOrder
	by               [maxPaths]*arrivalOrder
	tracked          uint16
	largest, settled uint64
	wait             time.Duration
	open             int
	present          [4 * orderHistory / 64]uint64

	total, lost         uint64
	afterLoss, repeated float64
	lastLost            bool
}

func (a *arrivals) add(path byte, number uint64, now time.Time, fresh, gap bool, trip time.Duration) bool {
	high := number > a.largest
	if a.record(number, fresh) {
		a.all.add(number, now)
		if a.all.below > a.settled {
			a.advance(a.all.below)
		}
	}
	if high {
		a.largest = number
	}

	o := a.by[path]
	if o == nil {
		o = new(arrivalOrder)
		a.by[path] = o
		a.tracked |= 1 << path
	}
	o.add(number, now)
	if gap && number >= o.below {
		o.gap = number
	}
	if !high && !gap {
		return number < a.settled
	}
	return a.settle(now, trip)
}

// A packet seen on another path is still useful to that path's clock,
// but only its first arrival closes a hole in the session bitmap.
func (a *arrivals) record(n uint64, fresh bool) bool {
	if a.settled == 0 {
		a.settled = 1
	}
	if n < a.settled {
		return fresh
	}
	if n-a.settled >= uint64(len(a.present))*64 {
		a.advance(n - orderHistory)
	}
	word := &a.present[n/64%uint64(len(a.present))]
	bit := uint64(1) << (n % 64)
	if *word&bit != 0 {
		return false
	}
	*word |= bit
	if n <= a.largest {
		a.open--
	} else {
		a.open += int(n - max(a.largest+1, a.settled))
	}
	return true
}

// Observe only transitions out of a loss, in packet order. Bit zero can
// follow a loss in the preceding word. Decay at the same sample boundary
// even when one report covers a long run of losses.
func (a *arrivals) transitions(missing, width uint64) {
	const history = 128
	follow := missing << 1
	if a.lastLost {
		follow |= 1
	}
	a.lastLost = missing>>(width-1) != 0
	for follow &= (uint64(1) << width) - 1; follow != 0; follow &= follow - 1 {
		if missing&(follow&-follow) != 0 {
			a.repeated++
		}
		a.afterLoss++
		if a.afterLoss >= history {
			a.afterLoss *= .5
			a.repeated *= .5
		}
	}
}

func (a *arrivals) advance(to uint64) bool {
	a.settled = max(1, a.settled)
	if a.settled >= to {
		return false
	}
	end := min(to, a.largest+1)
	missed := uint64(0)
	for n := a.settled; n < end; {
		word := &a.present[n/64%uint64(len(a.present))]
		offset := n % 64
		width := min(64-offset, end-n)
		mask := (uint64(1) << width) - 1
		loss := mask &^ (*word >> offset)
		*word &^= mask << offset
		if loss != 0 || a.lastLost {
			a.transitions(loss, width)
			missed += uint64(bits.OnesCount64(loss))
		}
		n += width
	}
	// A jump beyond the bitmap also leaves an unobserved prefix. It has
	// no adjacent samples from which to estimate conditional loss.
	a.open -= int(missed)
	a.lost += missed + (to - end)
	a.total += to - a.settled
	a.settled = to
	a.all.advance(to)
	return missed != 0 || end < to
}

// When several paths are active, a packet can still be in transit on
// the slowest one. Use their common watermark or wait at least one RTT.
func (a *arrivals) settle(now time.Time, trip time.Duration) bool {
	multi := a.tracked&(a.tracked-1) != 0
	var cutoff time.Time
	if multi {
		cutoff = now.Add(-trip)
	}
	a.wait = a.all.wait()
	var notify bool
	var active int
	through := a.largest + 1
	for paths := a.tracked; paths != 0; paths &= paths - 1 {
		o := a.by[bits.TrailingZeros16(paths)]
		count := len(o.older) + len(o.recent)
		if o.passed < count {
			o.expire(now, o.wait())
		}
		if o.gap != 0 && o.gap < o.below {
			notify, o.gap = true, 0
		}
		if multi && o.mark(count-1).at.After(cutoff) {
			active++
			through = min(through, o.below)
		}
	}
	if active > 1 {
		a.all.advance(through)
		a.wait = max(trip, a.wait)
	}
	a.all.expire(now, a.wait)
	return a.advance(a.all.below) || notify
}

func (a *arrivals) deadline() time.Time {
	var next time.Time
	if a.open > 0 {
		next = a.all.due(a.wait)
	}
	for paths := a.tracked; paths != 0; paths &= paths - 1 {
		o := a.by[bits.TrailingZeros16(paths)]
		if o.gap != 0 {
			due := o.due(o.wait())
			if next.IsZero() || !due.IsZero() && due.Before(next) {
				next = due
			}
		}
	}
	return next
}

func (a *arrivals) consecutive() float64 {
	if a.lost == 0 || a.total == 0 {
		return 0
	}
	// Start with eight independent observations before trusting runs.
	const prior = 8
	p := float64(a.lost) / float64(a.total)
	return max(p, (a.repeated+prior*p)/(a.afterLoss+prior))
}
