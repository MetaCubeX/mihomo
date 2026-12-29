package tsubasa

import (
	"bytes"
	"sort"
	"time"
)

// A stripe may be interleaved with other stripes and with packets carrying
// only parity. Its symbol index is independent of its packet number.
type inputStripe struct {
	path       byte
	brief      bool
	sources    [][]byte
	repairs    []repair
	buffers    []*packetBuffer
	count      int
	span       uint64
	whole      bool // true when the code uses one symbol per packet
	held, next int
	size       int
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
	if g.complete() || g.count != 0 && index >= g.count {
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

func (g *inputStripe) rebuild(first uint64) []streamPacket {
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
		if !ok || len(body) != len(p.body) || p.first != first || p.index != i || p.number > first+g.span {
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
	seen            map[uint64]bool
	stripes         map[uint64]*inputStripe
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
		if base-r.next > uint64(len(r.seen)) {
			for n := range r.seen {
				if n < base {
					delete(r.seen, n)
				}
			}
		} else {
			for n := r.next; n < base; n++ {
				delete(r.seen, n)
			}
		}
		r.next = base
		r.skipSeen()
	}
	for k, g := range r.stripes {
		if k < base {
			r.used -= g.size
			g.release()
			delete(r.stripes, k)
		}
	}
}

func (r *receiver) mark(n uint64) bool {
	if n < r.next || r.seen[n] || n-r.base >= receiveSpan {
		return false
	}
	if n == r.next {
		r.next++
		r.skipSeen()
	} else {
		r.seen[n] = true
	}
	return true
}

func (r *receiver) skipSeen() {
	for r.seen[r.next] {
		delete(r.seen, r.next)
		r.next++
	}
}

func (r *receiver) fits(first, last uint64) bool {
	if last >= r.base+receiveSpan {
		return false
	}
	if len(r.stripes) < maxStripes || r.stripes[first] != nil {
		return true
	}
	// The oldest stripe may be missing altogether. Its first repair
	// must be able to advance the watermark even when the table is full.
	for id := range r.stripes {
		if id < first {
			return false
		}
	}
	return true
}

func (r *receiver) stripe(first uint64) *inputStripe {
	g := r.stripes[first]
	if g == nil {
		g = new(inputStripe)
		r.stripes[first] = g
	}
	return g
}

// accept returns newly deliverable frames. Retained slices refer to an
// authenticated plaintext buffer, never the reusable socket read buffer.
func (r *receiver) accept(p streamPacket, now time.Time) []streamFrame {
	if p.base > p.number {
		return nil
	}
	if r.seen == nil {
		r.seen = make(map[uint64]bool)
		r.stripes = make(map[uint64]*inputStripe)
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
	if !p.copied && p.first >= r.base && p.first != 0 && (fresh || r.stripes[p.first] != nil) {
		g := r.stripe(p.first)
		g.path = p.path
		gap = p.index > g.next
		g.next = max(g.next, p.index+1)
	}
	if r.arrivals.add(p.path, p.number, now, fresh, gap, r.trip) {
		r.immediate = true
	}
	if !fresh {
		return nil
	}
	frames := p.frames
	if p.first >= r.base && p.first != 0 {
		g := r.stripe(p.first)
		g.brief = p.brief
		old := g.size
		g.add(p.index, p.body, p.buffer)
		frames = r.rebuild(frames, p.first, g)
		r.used += g.size - old
	}
	if repair {
		// A late repair can arrive after a newer stripe on the same lane
		// retired this one. Repeat its completion without opening it again.
		g := r.stripes[v.first]
		if g == nil && v.first < r.next || g != nil && g.complete() {
			if !v.brief {
				r.immediate, r.whole = true, reportRepeats
			}
			return frames
		}
		g = r.stripe(v.first)
		g.brief = v.brief
		old := g.size
		g.addRepair(v)
		frames = r.rebuild(frames, v.first, g)
		r.used += g.size - old
	}
	return frames
}

func (r *receiver) rebuild(frames []streamFrame, first uint64, g *inputStripe) []streamFrame {
	before := g.held
	for _, p := range g.rebuild(first) {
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
	ids := make([]uint64, 0, len(r.stripes))
	for first := range r.stripes {
		ids = append(ids, first)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	// Seeing a newer stripe on the same lane bounds the earlier one.
	// Once the whole prefix is present, next alone acknowledges it.
	var later [2]uint16
	start := len(ids)
	for i := len(ids) - 1; i >= 0; i-- {
		id := ids[i]
		g := r.stripes[id]
		if id <= r.next && g.next != 0 {
			k := 0
			if g.brief {
				k = 1
			}
			if later[k]&(1<<g.path) != 0 {
				r.used -= g.size
				g.release()
				delete(r.stripes, id)
				continue
			}
			later[k] |= 1 << g.path
		}
		start--
		ids[start] = id
	}
	ids = ids[start:]
	r.wide = extended && len(ids) > shortTally && now.Sub(r.lastWide) >= r.trip/8
	// Budget the wide report before encoding, leaving room for the
	// packet header, loss estimate and per-path watermarks.
	room := size - tallyReserve
	entries := make([]byte, 0, 64)
	n := 0
	for i, first := range ids {
		g := r.stripes[first]
		if g.complete() {
			room -= wholeTallyRoom
		} else {
			room -= partialTallyRoom
		}
		if n >= maxReportStripes || n >= shortTally && (!r.wide || room < 0) {
			break
		}
		delta := r.largest - first
		if i > 0 {
			delta = first - ids[i-1]
		}
		if g.complete() {
			entries = appendInts(entries, delta, 0)
		} else {
			entries = appendInts(entries, delta, uint64(g.held+1), uint64(len(g.repairs)))
		}
		n++
	}
	count := uint64(n) << 1
	if n < len(ids) {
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
