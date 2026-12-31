package tsubasa

import (
	"math/bits"
	"sort"
	"time"

	"github.com/metacubex/randv2"
)

// The main path takes the least served stream. Helpers work from the other
// end so a new request need not share a download's queue or its repairs.
func (m *mux) readyStreams(now time.Time) bool {
	t := &m.tx
	t.eligible = 0
	if len(t.ready) == 0 {
		return false
	}
	trip := initialRTT
	if m.main != nil {
		trip = max(m.main.trip(), time.Millisecond)
	}
	trips := min(now.Sub(t.halved)/trip, 63)
	if trips > 0 {
		t.halved = now
		t.busiest = 0
		for _, c := range m.live {
			c.age(uint64(trips))
		}
	}
	share := m.sendAllowance(t.writers)
	full := false
	for i := 0; i < len(t.ready); {
		c := t.ready[i]
		t.busiest = max(t.busiest, c.recent)
		if c.cut {
			// A newly announced window may leave no more room to flush.
			c.reap()
		}
		if c.output.Len() == 0 && c.opening == nil && !c.finPending {
			c.listed = false
			end := len(t.ready) - 1
			t.ready[i], t.ready[end] = t.ready[end], nil
			t.ready = t.ready[:end]
			continue
		}
		if c.output.Len() > share/2 {
			full = true
		}
		if c.output.Len() < share {
			c.writeReady.wake() // another writer may have drained or reset
		}
		if c.hasOutput() {
			t.ready[t.eligible], t.ready[i] = c, t.ready[t.eligible]
			t.eligible++
		}
		i++
	}
	// Changes during a turn only move the stream that just sent.
	ready := t.ready[:t.eligible]
	if len(ready) > 1 {
		sort.Slice(ready, func(i, j int) bool { return ready[i].recent < ready[j].recent })
	}
	return full
}

func (c *Conn) hasOutput() bool {
	return c.opening != nil || c.finPending && c.output.Len() == 0 || c.sendable() > 0
}

func (c *Conn) age(trips uint64) {
	c.recent >>= trips
	c.answer -= min(c.answer, trips*uint64(c.worth)/16)
	c.tx.busiest = max(c.tx.busiest, c.recent)
}

func (c *Conn) appendStream(body []byte, room int, flags *memberFlags) ([]byte, bool) {
	offset := c.written
	opening := c.opening != nil
	length := varintSize(uint64(room))
	space := room - len(body) - streamDataPrefixSize - varintSize(c.id) - varintSize(offset) - length
	if space <= len(c.opening) {
		return body, false
	}
	if c.opening != nil {
		if len(body)+len(c.opening)+streamFrameOverhead >= room {
			return body, false
		}
		space -= len(c.opening)
		body = append(body, c.opening...)
		c.opening = nil
		flags.sent = append(flags.sent, streamReceipt{id: c.id, open: true})
	}
	available := c.sendable()
	if available == 0 && (!c.finPending || c.output.Len() != 0) {
		return body, false
	}

	// LAST uses the rest of the packet for data and a three-byte stripe
	// suffix. It saves the length, flags and explicit MEMBER on full packets.
	last := available > space && c.wire.caps&capShort != 0
	if last {
		flags.last = len(body)
		space += 1 + length + memberRoom - lastTrailerSize
	}
	n := min(space, available)
	var fin byte
	if c.finPending && n == c.output.Len() {
		c.finPending = false
		fin = streamFIN
	}
	if last {
		body = appendInts(append(body, streamLast|fin), c.id, offset)
	} else {
		body = appendInts(append(body, streamData, fin), c.id, offset, uint64(n))
	}
	body = c.output.take(body, n)
	if n != 0 && c.output.Len() == 0 {
		c.tx.writers--
	}
	c.written += uint64(n)
	c.sent += uint64(n)
	c.recent += uint64(n)
	c.answer += uint64(n)
	if n > 0 && c.wire.client {
		c.expectReply(true)
	}
	c.unacked += n
	if !opening {
		flags.sent = append(flags.sent, streamReceipt{id: c.id})
	}
	f := &flags.sent[len(flags.sent)-1]
	f.n, f.fin = n, fin != 0
	c.tx.backlog -= n
	c.writeReady.wake()
	return body, true
}

// A COPY repeats the numbered bytes verbatim. Put the markers in the
// report so neither padding nor the path choice changes the FEC symbol.
func (m *mux) enqueueCopy(l *lane, report, body []byte, speed float64, now time.Time) bool {
	room := max(0, m.packetSize()-len(report)-len(body)-copyRoom)
	markers := 1 + min(room, randv2.IntN(8*copyRoom))
	length := uint64(len(report) + markers)
	size := 1 + varintSize(length) + int(length) + len(body)
	b := make([]byte, streamHeaderSize, streamHeaderSize+size)
	b = appendInts(append(b, streamReport), length)
	b = append(b, report...)
	for ; markers > 0; markers-- {
		b = append(b, streamCopy)
	}
	frame := m.putStreamHeader(append(b, body...))
	if !m.enqueue(outboundFrame{data: frame, path: l.udpPath, filler: true}) {
		return false
	}
	m.charge(l, size+m.streamOverhead(), speed, now)
	return true
}

// Idle paths get a chance to report. On active paths send at most one
// copy, and only if its expected saving covers its transmission time.
func (m *mux) copyShort(report, body []byte, first *lane, speed float64, now time.Time) {
	size := len(report) + len(body)
	arrival := first.arrival(size, 2, now, false)
	used := uint16(1) << first.id
	for bits.OnesCount16(used) < max(2, m.spread) {
		l, at := m.spare(used, size, now)
		if l == nil {
			return
		}
		if now.Sub(l.tx.heard) <= time.Second {
			saved := first.tx.rtt - max(0, at-arrival)
			chance := first.loss() * (1 - l.loss())
			if chance*float64(saved) >= float64(l.takes(size)) {
				m.enqueueCopy(l, report, body, speed, now)
			}
			return
		}
		if !m.enqueueCopy(l, report, body, speed, now) {
			return
		}
		used |= 1 << l.id
	}
}

func (t *sender) briefFlight(overhead int) int {
	bytes := 0
	for _, g := range t.pending {
		if !g.brief || g.done {
			continue
		}
		for i := len(g.sources) - g.flight; i < len(g.sources); i++ {
			bytes += len(g.sources[i]) + overhead
			if i < len(g.prefixes) {
				bytes += g.prefixes[i]
			}
		}
		for _, p := range g.flying {
			bytes += p.size + overhead
		}
	}
	return bytes
}

// A decision is valid for one packet. Window pressure can divert the
// scheduler to a helper, changing both the stream and eligible repairs.
type sendPlan struct {
	lane                             *lane
	repair                           *outputStripe
	behind, duplicate, ride, blocked bool
}

// A turn takes one snapshot of demand and path quality. Individual packets
// may use different paths as the windows fill or shorter streams finish.
type sendTurn struct {
	*mux
	selected *lane
	offered  bool
	owed     int
}

func (m *mux) startTurn(now time.Time) *sendTurn {
	t := &m.tx
	t.windowHeld = false
	due := m.rx.largest > 0 && (m.rx.immediate || !m.rx.ackAt.IsZero() && !now.Before(m.rx.ackAt))
	work := t.ping || len(t.ready)+len(t.control)+len(t.datagrams)+len(t.pending)+t.probes > 0
	initial := t.nextAck == 0 && m.rx.largest > 0
	if !work && !due && !initial || !m.refresh(now) {
		return nil
	}
	size := m.packetSize()
	if initial || work || len(t.unacked) > 0 {
		l := m.main
		if l == nil {
			l = m.lanes[bits.TrailingZeros16(m.mask)]
		}
		m.ackFrequency(l, size)
	}
	t.trimDatagrams(now, size)
	full := m.readyStreams(now)
	load := min(t.backlog, maxLoad)
	m.chooseMain(load, size, now)
	m.widen(now, load, full)
	return &sendTurn{mux: m, owed: m.reportSize(m.owed)}
}

func (turn *sendTurn) selectPacket(now time.Time, next *time.Time) (plan sendPlan) {
	m := turn.mux
	t := &m.tx
	size := m.packetSize()
	var first *Conn
	if t.eligible != 0 {
		first = t.ready[0]
	}
	repairBytes := len(t.repairQueue) * size
	repair := m.repairFor(nil)
	if repair == nil && first == nil && len(t.control)+len(t.datagrams)+t.probes == 0 && !t.ping {
		t.protectTail()
		if repair = m.repairFor(nil); repair == nil {
			m.stopSending(now, size)
			return
		}
	}

	// Cap the estimate used by delivery-time and rate calculations. A
	// large number of writers can queue more than the path can measure.
	backlog := min(t.backlog, maxLoad)
	blocked := t.blocked()
	waiting := !blocked && first != nil && first.recent*2 < t.busiest && first.output.Len() <= shortPackets*size
	if waiting && repair != nil && !repair.urgent() {
		repair = nil
	}
	windows := 1
	if repair != nil && repair.tail || repair == nil && (waiting || t.behindTail) {
		windows = 2
	}
	quick := repair != nil || t.probes > 0 || len(t.datagrams) > 0 || first == nil
	var l *lane
	if quick {
		l = m.fastest(size, windows, now)
		if l != nil && repair != nil && !repair.urgent() && l.losses.samples < lossHint && !m.main.full() {
			l = m.main
		}
	} else {
		l = m.forStream(first.output.Len(), size, windows, now)
	}
	// Queue pressure is local to the socket. Keep the lane and its
	// history, but do not consume reliable data until we have a slot.
	if l == nil {
		return
	}
	turn.selected = l
	assist := backlog
	if first == nil || blocked || !quick && l != m.main && t.eligible == 1 {
		assist = 0
	}
	load := backlog
	if l != m.main {
		load = 0
	}
	load += repairBytes
	if !quick && l != m.main {
		load = first.output.Len()
	}
	if !turn.offered {
		m.offer(l, min(load, maxLoad), assist, size, now)
		turn.offered = true
	}

	overhead := m.streamOverhead()
	datagram := len(t.datagrams) > 0 && !blocked
	brief := m.wire.caps&capShort != 0 && (datagram || repair != nil && repair.brief)
	open := (!blocked || repair != nil) && l.fits(size+overhead, windows)
	if brief {
		open = t.briefFlight(overhead)+size+overhead <= l.tx.rate.window()
	}
	ride := repair != nil && first != nil && now.Before(repair.rideBy) && !blocked && l.fits(size+overhead, 1)
	borrow := brief && l.next.Sub(now) < briefSpan && (datagram || !ride)
	if t.probes == 0 && (!open || !borrow && !l.paceReady(now, next)) {
		if helper := m.helperFor(l, size, assist, now, next); helper != nil {
			return sendPlan{lane: helper, behind: true, repair: m.repairFor(helper)}
		}
		if !open {
			m.holdWindow(l, now, next)
		}
		m.streamWaiting = true
		return
	}

	short := waiting || t.backlog > 0 && t.backlog <= shortPackets*size
	duplicate := short && repair == nil && m.mask&(m.mask-1) != 0 && m.wire.caps&capShort != 0
	if repair != nil && datagram && (ride || brief && !repair.brief) {
		repair, ride = nil, false
	} else if t.probes > 0 && repair == nil {
		repair = m.probeRepair(now)
	}
	return sendPlan{lane: l, repair: repair, ride: ride, duplicate: duplicate, blocked: blocked}
}

func (m *mux) stopSending(now time.Time, size int) {
	m.longSince = time.Time{}
	m.finishTrial()
	for _, l := range m.lanes {
		if l == nil {
			continue
		}
		m.pause(l, now, false)
		if l.tx.flight() > 0 && l.fits(size, 1) {
			l.tx.dry()
		}
	}
}

func (m *mux) holdWindow(l *lane, now time.Time, next *time.Time) {
	t := &m.tx
	t.windowHeld = true
	m.pause(l, now, true)
	if t.lastSend.IsZero() {
		t.lastSend = now
	}
	if due := t.lastSend.Add(m.timeout()); due.After(now) {
		*next = earlier(*next, due)
	} else {
		m.reschedule()
	}
}

func (m *mux) fillStreams(b []byte, p sendPlan, room int, now time.Time) ([]byte, memberFlags, bool) {
	t := &m.tx
	var flags memberFlags
	if p.blocked {
		return b, flags, false
	}
	data := false
	if !p.behind {
		before := len(b)
		for len(t.control) > 0 && len(b)+len(t.control[0]) <= room {
			frame := t.control[0]
			if frame[0] == streamReset {
				r := cursor{b: frame[1:]}
				flags.sent = append(flags.sent, streamReceipt{id: r.varint(), reset: true})
			}
			b = append(b, frame...)
			t.control[0] = nil
			t.control = t.control[1:]
		}
		if m.wire.caps&capShort == 0 {
			// Legacy datagrams share a bulk stripe with controls and streams.
			// A packet containing only datagrams need not be retransmitted.
			start := len(b)
			b = t.packDatagrams(b, room, now)
			data = len(b) > start
			flags.optional = data && start == before
		}
	}
	start, busiest := len(b), t.busiest
	for t.eligible > 0 {
		ready := t.ready[:t.eligible]
		i := 0
		if p.behind {
			if room-len(b) <= streamFrameOverhead {
				break
			}
			i = len(ready) - 1
		}
		c := ready[i]
		early := !p.behind && c.recent*2 < busiest
		priority := early && c.answer < uint64(m.worth) && m.wire.caps&capShort != 0
		if len(b) > start && priority != flags.priority {
			break
		}
		before := len(b)
		var payload bool
		b, payload = c.appendStream(b, room, &flags)
		if len(b) > before {
			data = data || payload
			flags.optional = false
			flags.sooner, flags.priority = flags.sooner || early, priority
		}
		if !c.hasOutput() {
			t.eligible--
			copy(ready[i:], ready[i+1:])
			ready[t.eligible] = c
		} else {
			if p.behind || before == len(b) {
				break
			}
			for i+1 < len(ready) && c.recent > ready[i+1].recent {
				ready[i], ready[i+1] = ready[i+1], c
				i++
			}
		}
		if flags.last != 0 {
			break
		}
	}
	return b, flags, data
}

// Leave space for membership and, when sending whole symbols, for the
// subsequent repair to carry the entire packet in one datagram.
func (m *mux) memberReserve(l *lane, head int) int {
	if m.canSendWhole(l) {
		// Allow the packet number to grow by a byte before the repair.
		return memberRoom + head + 1 + lastRepairHeaderSize + symbolLengthSize
	}
	return memberRoom
}

func (m *mux) packetBody(dst []byte, p sendPlan, size int, now time.Time) (body []byte, member *outputStripe, data bool) {
	t := &m.tx
	if p.repair != nil {
		body = m.repairPacket(dst, p.repair, p.lane, p.ride)
		data = true
		if !p.ride {
			return
		}
	} else {
		body = t.header(dst)
	}
	t.behindTail = false
	room := size - m.memberReserve(p.lane, t.headSize(t.number))
	if !p.behind && !p.blocked && len(t.datagrams) > 0 && m.wire.caps&capShort != 0 {
		body = t.packDatagrams(body, room, now)
		body, member = m.member(p.lane, body, memberFlags{brief: true}, now)
		return body, member, true
	}
	start := len(body)
	body, flags, payload := m.fillStreams(body, p, room, now)
	if len(body) > start {
		body, member = m.member(p.lane, body, flags, now)
	} else if p.repair == nil {
		body = append(body, streamPing)
	}
	return body, member, data || payload
}

func (turn *sendTurn) nextFrame(now time.Time, next *time.Time) outboundFrame {
	if turn == nil {
		return outboundFrame{}
	}
	m := turn.mux
	t := &m.tx
	due := m.rx.largest > 0 && (m.rx.immediate || !m.rx.ackAt.IsZero() && !now.Before(m.rx.ackAt))
	p := turn.selectPacket(now, next)
	if p.lane == nil {
		if due {
			l := m.fastest(m.packetSize(), 1, now)
			if l == nil && m.main != nil && !m.main.udpPath.full() {
				// An unnumbered ACK may use the reserve after data stops.
				l = m.main
			}
			if l == nil {
				return outboundFrame{}
			}
			turn.selected = l
			body := m.rx.reportBody(now, m.wire.caps, m.packetSize())
			reports := m.reportPaths(l.udpPath, m.rx.pending == 0)
			return m.ackFrame(l, body, reports, now)
		}
		return outboundFrame{}
	}
	size := m.packetSize()
	if p.duplicate {
		size -= copyRoom
	}
	m.closeFull(p.lane, now)
	head := t.headSize(t.number + 1)
	room := size - m.memberReserve(p.lane, head)
	need := 0
	if !p.behind && p.repair == nil && len(t.datagrams) > 0 {
		need = t.datagrams[0].size()
	}
	// Reserve the link's pending reports once per turn. A whole datagram
	// takes precedence over both the reservation and an optional ACK.
	reserved := 0
	if (p.repair == nil || p.ride) && head+2+need <= room-turn.owed {
		reserved, turn.owed = turn.owed, 0
		room -= reserved
	}
	var report []byte
	var reports uint16
	var prefix int
	if !p.behind && m.rx.largest > 0 && (due || !m.rx.ackAt.IsZero()) {
		report = m.rx.reportBody(now, m.wire.caps, m.packetSize())
		reports = m.reportPaths(p.lane.udpPath, m.rx.pending == 0)
		space := reportPacketSize(report)
		fits := head+space+need <= room
		if g := p.repair; g != nil {
			symbol := (g.longest+g.cost()-1)/g.cost() + symbolLengthSize
			fits = head+space+repairHeader+symbol <= size-memberRoom
		}
		if !fits {
			if due {
				return m.ackFrame(p.lane, report, reports, now)
			}
			report, reports = nil, 0
		} else {
			prefix = space
			size -= space
		}
	}
	// Build the numbered body after the header and report. Only that body
	// belongs to the stripe, so the writer can still add path fields later.
	capacity := size
	if p.repair == nil && need == 0 && t.backlog < size {
		capacity = min(size, head+t.backlog+streamFrameOverhead+memberRoom)
	}
	buf := m.buffers.get(streamHeaderSize + prefix + capacity)
	frame := buf.data[:streamHeaderSize]
	if len(report) > 0 {
		frame = appendReport(frame, report)
	}
	own, member, data := m.packetBody(frame[len(frame):], p, size-reserved, now)
	frame = append(frame, own...)
	buf.data = frame
	if member != nil {
		member.buffers = append(member.buffers, buf.retain())
	}
	b := frame[streamHeaderSize:]
	if len(report) > 0 {
		m.reported(now, p.lane, reports)
	}
	if member != nil && (member.brief || member.priority) {
		member.prefixes = append(member.prefixes, len(b)-len(own))
	}
	if g := p.repair; g != nil && member == nil {
		g.flying[len(g.flying)-1].size = len(b)
	}
	t.ping = false
	if t.probes > 0 {
		t.probes--
	}
	speed := m.sendingRate(p.lane, now, len(b), data, member != nil, p.repair)
	t.track(p.lane.id, len(b))
	cost := len(b) + m.streamOverhead() + reserved
	m.charge(p.lane, cost, speed, now)
	if !data {
		cost = 0
	}
	if p.duplicate && member != nil && !member.brief {
		m.copyShort(report, own, p.lane, speed, now)
	}
	return outboundFrame{data: m.putStreamHeader(frame), buffer: buf, path: p.lane.udpPath, stream: m, reports: reports, filler: !data, cost: cost}
}
