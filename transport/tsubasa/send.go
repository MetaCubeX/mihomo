package tsubasa

import (
	"time"

	"github.com/metacubex/randv2"
)

const (
	streamKeepalive      = 50 * time.Second
	maxUnreportedMembers = 32
	maxPTOProbes         = 2
	maxPTOBackoff        = 10
	replyProbeRounds     = 4
	maxReplySilence      = 2 * time.Second
	minFullResponse      = 1000
)

type sender struct {
	disableTailRepair                    bool
	number                               uint64
	unacked                              []streamFlight
	unsettled                            int64
	pending                              []*outputStripe
	repairQueue                          []*outputStripe
	short                                *outputStripe
	progress                             ackProgress
	odds                                 repairOdds
	fec                                  stripeFEC
	repairBuf                            []byte // spare output from a fully sent batch
	lastMember, peerMark                 uint64
	markAt, lastDatagram, crowded        time.Time
	datagramGap                          time.Duration
	ping, behindTail, certify            bool
	inFlight, bytes                      int
	control                              [][]byte
	datagrams                            []queuedDatagram
	ready                                []*Conn
	writers                              int // TCP streams with queued bytes
	eligible                             int
	backlog                              int
	halved                               time.Time
	busiest                              uint64
	lastSend, lastPacket                 time.Time
	lastReceived                         time.Time
	waitingReplies, largestData, probeIn int
	keepIn                               time.Duration
	windowHeld                           bool
	probes, backoff                      int
	nextAck                              uint64
	ackCount                             int
	ackDelay                             time.Duration
}

// A stripe may have been recovered while reports, probes or repairs are
// still on the way. Keep their path and watermark until the peer settles
// the packet numbers. Numbers are consecutive, ending at sender.number.
type streamFlight struct {
	mark uint64
	size uint16
	path byte
}

func (t *sender) watermark(number uint64) uint64 {
	if len(t.pending) > 0 {
		return t.pending[0].first
	}
	return number
}

func (t *sender) headSize(number uint64) int {
	return varintSize(number) + varintSize(number-t.watermark(number))
}

func (t *sender) header(dst []byte) []byte {
	t.number++
	return appendInts(dst, t.number, t.number-t.watermark(t.number))
}

func (t *sender) track(id byte, size int) {
	if len(t.unacked) >= receiveSpan {
		t.unsettled -= int64(t.unacked[0].size)
		t.unacked = t.unacked[1:]
	}
	t.unacked = append(t.unacked, streamFlight{mark: t.watermark(t.number), path: id, size: uint16(size)})
	t.unsettled += int64(size)
}

// Packet numbers and watermarks follow scheduling order. Start the
// retransmission timer when the path actually takes the packet.
func (m *mux) sentPacket(now time.Time) {
	t := &m.tx
	t.lastPacket = now
	if len(t.unacked) > 0 {
		if t.lastSend.IsZero() {
			m.reschedule()
		}
		t.lastSend = now
	}
}

func (t *sender) settle(largest uint64) {
	first := t.number - uint64(len(t.unacked)) + 1
	if largest >= first && largest <= t.number {
		t.peerMark = max(t.peerMark, t.unacked[largest-first].mark)
	}
	for len(t.unacked) > 0 && first < max(t.progress.next, t.progress.passed(t.unacked[0].path)) {
		t.unsettled -= int64(t.unacked[0].size)
		t.unacked = t.unacked[1:]
		first++
	}
	if len(t.unacked) == 0 {
		t.lastSend = time.Time{}
		t.probes = 0
	}
}

func (t *sender) blocked() bool {
	return len(t.pending) > 0 && t.number+1-t.pending[0].first >= receiveSpan
}

func (m *mux) sendReliable(frame []byte) {
	if m.err != nil {
		return
	}
	if len(m.tx.control) >= maxStreams*2 {
		m.terminate(errSessionClosed)
		return
	}
	m.tx.control = append(m.tx.control, frame)
	m.reschedule()
}

func (m *mux) streamFrame(body []byte) []byte {
	b := make([]byte, streamHeaderSize, streamHeaderSize+len(body))
	return m.putStreamHeader(append(b, body...))
}

// Reserve the long header until we know whether the frame needs padding.
func (m *mux) putStreamHeader(b []byte) []byte {
	size := len(b) - streamHeaderSize
	if m.streamHeader() == shortStreamHeaderSize && !m.inWindow(size+shortStreamHeaderSize+m.wire.overhead()) {
		b = b[streamHeaderSize-shortStreamHeaderSize:]
		b[0], b[1] = frameShortStream, byte(m.token)
	} else {
		b[0] = frameStream
		be.PutUint16(b[1:], uint16(size))
		be.PutUint32(b[streamTokenOffset:], m.token)
	}
	return b
}

func (m *mux) streamHeader() int {
	if !m.peerKnows || m.wire.caps&capShort == 0 {
		return streamHeaderSize
	}
	for token := range m.muxes {
		if token != m.token && byte(token) == byte(m.token) {
			return streamHeaderSize
		}
	}
	return shortStreamHeaderSize
}

func (m *mux) streamOverhead() int {
	// The path counts sealed bytes, before the camouflage prefix.
	if m.wire.caps&capShort != 0 {
		return shortStreamHeaderSize + m.wire.sealedOverhead()
	}
	return streamHeaderSize + m.wire.sealedOverhead()
}

func (m *mux) reportsQueued() bool {
	l := m.main
	return l != nil && l.tx.out-l.tx.low.value() > l.tx.rtt/4
}

// Reports can pass a full congestion window. Charge their overhead to
// the next paced transmission, and let the selected path report first.
func (m *mux) ackFrame(l *lane, body []byte, reports uint16, now time.Time) outboundFrame {
	size := reportPacketSize(body) + m.reportSize(reports)
	buf := m.buffers.get(streamHeaderSize + size)
	buf.data = appendReport(buf.data[:streamHeaderSize], body)
	l.reportBytes += size + m.streamOverhead()
	m.reported(now, l, reports)
	return outboundFrame{data: m.putStreamHeader(buf.data), buffer: buf, path: l.udpPath, reports: reports, filler: true}
}

func (m *mux) packetSize() int {
	header := m.streamHeader()
	size := m.payloadLimit() - header
	// A short STREAM inside the window becomes a long one for padding.
	// Leave space for the larger header even at the top of the path.
	const extra = streamHeaderSize - shortStreamHeaderSize
	if top := m.wireSize(); header == shortStreamHeaderSize && m.avoidHigh < top && m.avoidHigh > top-extra {
		size -= extra
	}
	if m.behindHello() {
		size -= max(m.wireSize()+earlyHeader-quicClientHeaderSize-initialSize, 0)
	}
	return size
}

func (m *mux) ackFrequency(l *lane, size int) {
	t := &m.tx
	if l.tx.rtt <= 0 || size < 256 {
		return
	}
	count := min(maxAckEvery, max(1, l.tx.rate.window()/(4*size)))
	wait := min(maxAckDelay, max(time.Millisecond, l.tx.rtt/4))
	if t.ackCount == count && wait > t.ackDelay*3/4 && wait < t.ackDelay*5/4 {
		return
	}
	t.nextAck++
	t.ackCount, t.ackDelay = count, wait
	m.sendReliable(appendInts([]byte{streamAckRate}, t.nextAck, uint64(count), uint64(wait/time.Microsecond)))
}

func (m *mux) timeout() time.Duration {
	var trip, jitter time.Duration
	for _, l := range m.lanes {
		if l != nil && (l == m.main || l.tx.flight() > 0) && l.tx.rtt+4*l.tx.deviation > trip+4*jitter {
			trip, jitter = l.tx.rtt, l.tx.deviation
		}
	}
	if trip == 0 {
		trip, jitter = initialRTT, initialRTT/2
	}
	return (trip + max(4*jitter, time.Millisecond) + maxAckDelay) << m.tx.backoff
}

// An acknowledged request can still be waiting for its first response.
// Count streams, not writes, so one reply settles all writes on that stream.
func (c *Conn) expectReply(waiting bool) {
	if c.awaitingReply == waiting {
		return
	}
	c.awaitingReply = waiting
	if waiting {
		c.tx.waitingReplies++
		if c.tx.probeIn == 0 {
			c.tx.probeIn = replyProbeRounds
		}
	} else {
		c.tx.waitingReplies--
	}
}

// A full packet in a download suggests that more is on the way. Measure
// fullness against the peer's packets, since MTUs can differ by direction.
func (t *sender) expectMore(n int, fin bool) {
	t.largestData = max(t.largestData, n)
	switch {
	case !fin && n >= max(minFullResponse, t.largestData*15/16):
		t.probeIn = 1
	case t.waitingReplies > 0:
		t.probeIn = replyProbeRounds
	default:
		t.probeIn = 0
	}
}

func (m *mux) keepStream(now, next time.Time) time.Time {
	t := &m.tx
	if !m.wire.client || t.ping || len(t.unacked) > 0 || len(m.streams) == 0 {
		return next
	}
	// A peer with Back counts outer traffic towards stream activity.
	// It still needs a numbered probe if an answer has stalled.
	var due time.Time
	if m.wire.peerCaps&capBack == 0 && !t.lastPacket.IsZero() {
		if t.keepIn == 0 {
			t.keepIn = time.Duration((.7 + .3*randv2.Float64()) * float64(streamKeepalive))
		}
		due = t.lastPacket.Add(t.keepIn)
	}
	if t.probeIn > 0 {
		last := t.lastPacket
		if t.lastReceived.After(last) {
			last = t.lastReceived
		}
		at := last.Add(time.Duration(t.probeIn) * m.timeout())
		if due.IsZero() || at.Before(due) {
			due = at
		}
	}
	if due.IsZero() || now.Before(due) {
		return earlier(next, due)
	}
	t.ping, t.keepIn = true, 0
	if t.probeIn > 0 {
		t.probeIn *= 2
		if time.Duration(t.probeIn)*m.timeout() > maxReplySilence {
			t.probeIn = 0
		}
	}
	return next
}

func (m *mux) timers(now, next time.Time) time.Time {
	t := &m.tx
	for _, l := range m.lanes {
		if l == nil || l.quietAt.IsZero() {
			continue
		}
		if now.Before(l.quietAt) {
			next = earlier(next, l.quietAt)
		} else {
			m.endBurst(l, now)
		}
	}
	if g := t.short; g != nil {
		if now.Before(g.quiet) {
			next = earlier(next, g.quiet)
		} else {
			m.closeStripe(g, now, true)
		}
	}
	for _, g := range t.pending {
		if g.brief && !g.priority && g.closed {
			if until := g.sent.Add(time.Second); now.Before(until) {
				next = earlier(next, until)
			} else {
				g.giveUp()
			}
		}
	}
	m.releaseStripes(now)
	if !t.markAt.IsZero() {
		if now.Before(t.markAt) {
			next = earlier(next, t.markAt)
		} else {
			t.markAt = time.Time{}
			t.ping = t.ping || len(t.pending) == 0 && t.lastMember >= t.peerMark+maxUnreportedMembers
		}
	}
	next = m.keepStream(now, next)
	if t.lastSend.IsZero() || len(t.unacked) == 0 && !t.windowHeld {
		return next
	}
	due := t.lastSend.Add(m.timeout())
	if !now.Before(due) {
		t.backoff = min(t.backoff+1, maxPTOBackoff)
		t.probes = maxPTOProbes
		t.lastSend = now
		due = now.Add(m.timeout())
	}
	return earlier(next, due)
}
