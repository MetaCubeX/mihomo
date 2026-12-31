package tsubasa

import (
	"sort"
	"time"
)

const (
	reorderDepth = 256
	reorderWait  = 40 * time.Millisecond
)

// Only complete datagrams take a position in the link's DATA sequence.
// Keep the common in-order case allocation free. The short sorted queue
// exists only while waiting for another path or a repair.
type datagramOrder struct {
	depth   uint32
	hold    time.Duration
	next    uint32
	waiting []heldDatagram
	due     time.Time
	late    map[uint32]time.Time
	skipped []uint32
}

type heldDatagram struct {
	seq  uint32
	data []byte
	at   time.Time
}

func (o *datagramOrder) push(seq uint32, data []byte, now time.Time, deliver func([]byte)) {
	if o.depth == 0 {
		o.depth = reorderDepth
	}
	if o.hold == 0 {
		o.hold = reorderWait
	}
	if int32(seq-o.next) < 0 {
		if at, ok := o.late[seq]; ok {
			delete(o.late, seq)
			if now.Sub(at) <= time.Second {
				deliver(data)
			}
		}
		return
	}
	if seq-o.next >= o.depth {
		o.advance(seq-o.depth+1, now, deliver)
	}
	if seq == o.next {
		deliver(data)
		o.next++
		if len(o.waiting) > 0 {
			o.advance(o.next, now, deliver)
		}
		return
	}
	i := sort.Search(len(o.waiting), func(i int) bool {
		return int32(o.waiting[i].seq-seq) >= 0
	})
	if i < len(o.waiting) && o.waiting[i].seq == seq {
		return
	}
	o.waiting = append(o.waiting, heldDatagram{})
	copy(o.waiting[i+1:], o.waiting[i:])
	o.waiting[i] = heldDatagram{seq: seq, data: data, at: now}
	if o.due.IsZero() {
		o.due = now.Add(o.hold)
	}
}

// A packet skipped at the deadline may still arrive once. Retain just
// the last four windows of gaps, even after a very large sequence jump.
func (o *datagramOrder) skip(to uint32, now time.Time) {
	if o.next == to {
		return
	}
	if o.late == nil {
		o.late = make(map[uint32]time.Time)
	}
	lateLimit := 4 * int(o.depth)
	for n := to - min(to-o.next, uint32(lateLimit)); n != to; n++ {
		o.late[n] = now
		o.skipped = append(o.skipped, n)
	}
	for len(o.skipped) > 0 {
		n := o.skipped[0]
		if at, ok := o.late[n]; ok && len(o.skipped) <= lateLimit && now.Sub(at) <= time.Second {
			break
		}
		delete(o.late, n)
		o.skipped = o.skipped[1:]
	}
	o.next = to
}

func (o *datagramOrder) advance(to uint32, now time.Time, deliver func([]byte)) {
	for len(o.waiting) > 0 {
		p := o.waiting[0]
		if int32(p.seq-to) > 0 && p.seq != o.next {
			break
		}
		o.skip(p.seq, now)
		deliver(p.data)
		o.next++
		o.waiting[0] = heldDatagram{}
		o.waiting = o.waiting[1:]
	}
	if int32(to-o.next) > 0 {
		o.skip(to, now)
	}
	o.due = time.Time{}
	for _, p := range o.waiting {
		if due := p.at.Add(o.hold); o.due.IsZero() || due.Before(o.due) {
			o.due = due
		}
	}
}

func (o *datagramOrder) release(now time.Time, deliver func([]byte)) {
	for len(o.waiting) > 0 && !now.Before(o.due) {
		o.advance(o.waiting[0].seq, now, deliver)
	}
}
