package tsubasa

import (
	"bytes"
	"math/bits"
	"sort"
	"time"
)

// A stripe may be interleaved with other stripes and with packets carrying
// only parity. Its symbol index is independent of its packet number.
type inputStripe struct {
	first, last, end uint64 // first number, highest original member, next stripe on this lane
	path             byte
	brief            bool
	sources          [][]byte
	repairs          []repair
	buffers          []*packetBuffer
	count            int
	span             uint64
	whole            bool // true when the code uses one symbol per packet
	released         bool // all members arrived before the first repair
	held, next       int
	size             int
}

func (g *inputStripe) complete() bool {
	return g.count > 0 && g.held == g.count
}

func (g *inputStripe) release() {
	for _, b := range g.buffers {
		b.release()
	}
	g.buffers, g.sources, g.repairs, g.size = nil, nil, nil, 0
}

func (g *inputStripe) add(index int, data []byte, buf *packetBuffer) {
	if g.released || g.complete() || g.count != 0 && index >= g.count {
		return
	}
	for len(g.sources) <= index {
		g.sources = append(g.sources, nil)
	}
	if g.sources[index] == nil {
		g.sources[index] = data
		if buf != nil {
			g.buffers = append(g.buffers, buf.retain())
		}
		g.size += len(data)
		g.held++
	}
}

func (g *inputStripe) addRepair(p *streamParity) {
	if g.released {
		if p.count == g.held {
			g.count = p.count
		}
		return
	}
	// A sender can switch to smaller repair packets when a full symbol
	// no longer fits. The source packets are the same, the equations are not.
	if g.whole && !p.whole && !p.brief && g.count == p.count && g.span == p.span {
		for _, r := range g.repairs {
			g.size -= len(r.data)
		}
		g.repairs = nil
		g.whole = false
	}
	if g.count == 0 {
		if len(g.sources) > p.count {
			return
		}
		g.count, g.span, g.whole = p.count, p.span, p.whole
	} else if g.count != p.count || g.span != p.span || g.whole != p.whole {
		return
	}
	if len(g.repairs) >= 2*g.count+8 || g.complete() {
		return
	}
	for _, r := range g.repairs {
		if r.seed == p.seed || len(r.data) != len(p.data) {
			return
		}
	}
	// A repair can ride in a member of another stripe. Keep just the
	// equation so either stripe can release its packets independently.
	g.repairs = append(g.repairs, repair{seed: p.seed, data: bytes.Clone(p.data)})
	g.size += len(p.data)
}

func halves(packets [][]byte) [][]byte {
	out := make([][]byte, 0, 2*len(packets))
	for _, p := range packets {
		mid := (len(p) + 1) / 2
		out = append(out, p[:mid], p[mid:])
	}
	return out
}

func (g *inputStripe) rebuild() []streamPacket {
	missing := g.count - g.held
	if missing <= 0 || len(g.repairs) < missing || !g.whole && len(g.repairs) < 2*missing {
		return nil
	}
	src := make([][]byte, g.count)
	copy(src, g.sources)
	if !g.whole {
		src = halves(src)
	}
	if !recoverSymbols(src, g.repairs, false) {
		return nil
	}
	rebuilt := make([]streamPacket, 0, missing)
	for i := 0; i < g.count; i++ {
		if i < len(g.sources) && g.sources[i] != nil {
			continue
		}
		body := src[i]
		if !g.whole {
			body = append(src[2*i], src[2*i+1]...)
		}
		p, ok := parseStreamPacket(body)
		if !ok || len(body) != len(p.body) || p.first != g.first || p.index != i || p.number > g.first+g.span {
			return nil
		}
		rebuilt = append(rebuilt, p)
	}
	return rebuilt
}

const (
	receiveSpan      = 1 << 18
	maxStripes       = 4096
	shortTally       = 32
	tallyReserve     = 84
	wholeTallyRoom   = 3 // delta and completion marker
	partialTallyRoom = 6 // delta, held count and repair count
	reportRepeats    = 3 // reports sent when a stripe becomes complete
)

// next accounts for every packet, including rebuilt ones. base is the
// sender's release point: older packets can no longer be needed for repairs.
type receiver struct {
	window uint64
	arrivals
	base, next      uint64
	seen            map[uint64]uint64 // 64 packet numbers per word, only above a gap
	stripes         []*inputStripe    // ordered by first packet, as in a tally
	used, pending   int
	trip            time.Duration
	ackAt, lastWide time.Time
	immediate       bool
	repeat, whole   int
	wide            bool
}

func (r *receiver) advance(base uint64) {
	if base <= r.base {
		return
	}
	r.base = base
	if r.next < base {
		from, to := r.next/64, base/64
		if to-from < uint64(len(r.seen)) {
			for word := from; word < to; word++ {
				delete(r.seen, word)
			}
		} else {
			for word := range r.seen {
				if word < to {
					delete(r.seen, word)
				}
			}
		}
		r.next = base
		r.skipSeen()
	}
	n := 0
	for n < len(r.stripes) && r.stripes[n].first < base {
		g := r.stripes[n]
		r.used -= g.size
		g.release()
		r.stripes[n] = nil
		n++
	}
	if n == len(r.stripes) {
		r.stripes = r.stripes[:0]
	} else {
		r.stripes = r.stripes[n:]
	}
}

func (r *receiver) mark(n uint64) bool {
	if n < r.next || n-r.base >= receiveSpan {
		return false
	}
	if n == r.next {
		r.next++
		r.skipSeen()
		return true
	}
	word, bit := n/64, uint64(1)<<(n%64)
	if r.seen[word]&bit != 0 {
		return false
	}
	if r.seen == nil {
		r.seen = make(map[uint64]uint64)
	}
	r.seen[word] |= bit
	return true
}

func (r *receiver) skipSeen() {
	for len(r.seen) > 0 {
		word := r.next / 64
		remaining := r.seen[word] >> (r.next % 64)
		run := bits.TrailingZeros64(^remaining)
		r.next += uint64(run)
		if remaining>>run != 0 {
			return
		}
		delete(r.seen, word)
		if run == 0 || r.next%64 != 0 {
			return
		}
	}
}

func (r *receiver) fits(first, last uint64) bool {
	if last >= r.base+receiveSpan {
		return false
	}
	// Even a full table needs to accept the first repair of a missing
	// oldest stripe, which can release the entire window.
	if len(r.stripes) < maxStripes || first < r.stripes[0].first {
		return true
	}
	_, g := r.stripe(first, false)
	return g != nil
}

func (r *receiver) stripe(first uint64, create bool) (int, *inputStripe) {
	i := len(r.stripes)
	if i > 0 && first == r.stripes[i-1].first {
		return i - 1, r.stripes[i-1]
	}
	if i > 0 && first < r.stripes[i-1].first {
		i = sort.Search(i, func(j int) bool { return r.stripes[j].first >= first })
		if r.stripes[i].first == first {
			return i, r.stripes[i]
		}
	}
	if !create {
		return i, nil
	}
	g := &inputStripe{first: first}
	r.stripes = append(r.stripes, nil)
	copy(r.stripes[i+1:], r.stripes[i:])
	r.stripes[i] = g
	return i, g
}

// A new stripe closes the previous one of the same kind on this path.
// Copies sent on a second path cannot establish either boundary.
func (r *receiver) beginStripe(i int) {
	g := r.stripes[i]
	for j := i - 1; j >= 0; j-- {
		older := r.stripes[j]
		if older.next != 0 && older.path == g.path && older.brief == g.brief {
			older.end = g.first
			r.releaseCovered(older)
			break
		}
	}
	for _, newer := range r.stripes[i+1:] {
		if newer.next != 0 && newer.path == g.path && newer.brief == g.brief {
			g.end = newer.first
			break
		}
	}
}

// An earlier gap can hold back the watermark long after this stripe
// arrived. Keep its tally, but release the symbols once every index and
// every intervening packet up to the next stripe is accounted for.
func (r *receiver) releaseCovered(g *inputStripe) {
	if g.last >= g.end || g.released || g.count != 0 || g.held != g.next || len(g.sources) != g.next {
		return
	}
	for n := max(g.last+1, r.next); n < g.end; {
		word := r.seen[n/64] >> (n % 64)
		if word&1 == 0 {
			return
		}
		n += uint64(bits.TrailingZeros64(^word))
	}
	r.used -= g.size
	g.release()
	g.released = true
}

// accept returns newly deliverable frames. Retained slices refer to an
// authenticated plaintext buffer, never the reusable socket read buffer.
func (r *receiver) accept(p streamPacket, now time.Time) []streamFrame {
	if p.base > p.number {
		return nil
	}
	r.advance(p.base)
	// A standalone repair covers older numbers. When its own number
	// no longer fits the receive window, process it without storing it.
	outside := p.number >= r.base+receiveSpan
	if outside && (p.parity == nil || p.first != 0 || len(p.frames) > 0) {
		return nil
	}
	window := r.window
	if window == 0 {
		window = connectionWindow
	}
	maxStripeBytes := 2*window + 4<<20
	if p.first != 0 && (uint64(r.used) > maxStripeBytes || !r.fits(p.first, p.number)) {
		return nil
	}
	v := p.parity
	repair := v != nil && v.first >= r.base && r.fits(v.first, v.first+v.span) &&
		(uint64(r.used) <= maxStripeBytes || v.first == r.base)
	if v != nil && p.first == 0 && v.first >= r.base && !repair {
		return nil
	}
	if r.pending == 0 && r.whole == 0 {
		r.ackAt = time.Time{}
	}
	r.pending++
	if r.trip <= 0 {
		r.trip = initialRTT
	}
	fresh := outside || r.mark(p.number)
	gap := false
	var member *inputStripe
	if p.first >= r.base && p.first != 0 {
		var i int
		i, member = r.stripe(p.first, fresh)
		if fresh {
			member.brief = p.brief
		}
		if member != nil && !p.copied {
			if member.next == 0 {
				member.path = p.path
				r.beginStripe(i)
			}
			gap = p.index > member.next
			if p.index >= member.next {
				member.next, member.last = p.index+1, p.number
				if !fresh {
					// The copy arrived first, without the original path.
					r.releaseCovered(member)
				}
			}
		}
	}
	if r.arrivals.add(p.path, p.number, now, fresh, gap, r.trip) {
		r.immediate = true
	}
	if !fresh {
		return nil
	}
	frames := p.frames
	if member != nil {
		old := member.size
		member.add(p.index, p.body, p.buffer)
		frames = r.rebuild(frames, member)
		r.used += member.size - old
		r.releaseCovered(member)
	}
	if repair {
		// A late repair can arrive after a newer stripe on the same lane
		// retired this one. Repeat its completion without opening it again.
		_, g := r.stripe(v.first, v.first >= r.next)
		if g == nil || g.complete() {
			if !v.brief {
				r.immediate, r.whole = true, reportRepeats
			}
			return frames
		}
		g.brief = v.brief
		old := g.size
		g.addRepair(v)
		frames = r.rebuild(frames, g)
		r.used += g.size - old
	}
	return frames
}

func (r *receiver) rebuild(frames []streamFrame, g *inputStripe) []streamFrame {
	before := g.held
	for _, p := range g.rebuild() {
		if r.mark(p.number) {
			g.add(p.index, p.body, nil)
			frames = append(frames, p.frames...)
		}
	}
	if g.complete() {
		// Only the completion record is needed until the watermark moves.
		g.release()
		if !g.brief {
			r.immediate, r.whole = true, reportRepeats
		} else if before < g.held {
			r.immediate = true
		}
	}
	return frames
}

func (r *receiver) reportBody(now time.Time, caps uint64, size int) []byte {
	r.settle(now, r.trip)
	r.next = max(r.next, 1)
	top := r.largest + 1
	b := appendInts([]byte{streamTally}, r.largest, top-r.settled, top-min(top, r.next))
	extended := caps&(capWideTally|capShort) != 0
	// Once the whole prefix through a stripe is present, next alone
	// acknowledges it. Leave the suffix above the gap untouched.
	start := sort.Search(len(r.stripes), func(i int) bool { return r.stripes[i].first >= r.next })
	for i := start - 1; i >= 0; i-- {
		g := r.stripes[i]
		if g.end != 0 && g.end <= r.next {
			r.used -= g.size
			g.release()
			continue
		}
		start--
		r.stripes[start] = g
	}
	for i := range r.stripes[:start] {
		r.stripes[i] = nil
	}
	r.stripes = r.stripes[start:]
	r.wide = extended && len(r.stripes) > shortTally && now.Sub(r.lastWide) >= r.trip/8
	// Budget the wide report before encoding, leaving room for the
	// packet header, loss estimate and per-path watermarks.
	room := size - tallyReserve
	entries := make([]byte, 0, 64)
	n := 0
	for i, g := range r.stripes {
		if g.complete() {
			room -= wholeTallyRoom
		} else {
			room -= partialTallyRoom
		}
		if n >= maxReportStripes || n >= shortTally && (!r.wide || room < 0) {
			break
		}
		delta := r.largest - g.first
		if i > 0 {
			delta = g.first - r.stripes[i-1].first
		}
		if g.complete() {
			entries = appendInts(entries, delta, 0)
		} else {
			entries = appendInts(entries, delta, uint64(g.held+1), uint64(len(g.repairs)))
		}
		n++
	}
	count := uint64(n) << 1
	if n < len(r.stripes) {
		count++
	}
	b = append(appendInts(b, count), entries...)
	if extended {
		b = appendInts(append(b, streamAgain), uint64(r.consecutive()*streamAgainScale+.5))
	}
	if caps&capShort != 0 {
		at := len(b)
		for id, o := range r.by {
			if o == nil || o.below <= r.settled || len(b)+12 > size {
				continue
			}
			if len(b) == at {
				b = append(b, streamPaths, 0)
			}
			b[at+1]++
			b = appendInts(append(b, byte(id)), top-o.below)
		}
	}
	return b
}
