package tsubasa

import (
	"sync"
	"time"
)

// WINDOW parameters are local receive limits. The other end may already
// have sent data using the protocol defaults when it learns a smaller limit.
type streamLimits struct {
	conn, initial, top uint64
	sendBuffer         int
}

func (c Config) limits() streamLimits {
	w := streamLimits{conn: c.ConnWindow, initial: c.StreamWindow, sendBuffer: c.StreamSendBuffer}
	if w.conn == 0 {
		w.conn = connectionWindow
	}
	if w.initial == 0 {
		w.initial, w.top = w.conn/4, w.conn/2
	} else {
		w.top = w.initial
	}
	return w
}

// Only TCP streams with unsent data share the default budget. An explicit
// stream-send-buffer retains its per-stream meaning across config reloads.
func (m *mux) sendAllowance(writers int) int {
	if m.limits.sendBuffer != 0 {
		return m.limits.sendBuffer
	}
	return max(32<<10, streamWindow/max(1, writers))
}

// Advertised credit is irrevocable. After a reduction the peer can finish
// sending what it was granted, then the smaller window takes effect.
func (m *mux) resize(limits streamLimits) {
	previous := m.limits
	m.limits = limits
	if limits.sendBuffer != previous.sendBuffer {
		for _, c := range m.live {
			c.writeReady.wake()
		}
	}
	if limits.initial == previous.initial && limits.conn == previous.conn {
		return
	}
	m.rx.window = limits.conn
	m.recvMax = max(m.recvMax, m.consumed+limits.conn)
	for _, c := range m.streams {
		c.recvMax = max(c.recvMax, limits.initial)
	}
	m.sendReliable(appendInts([]byte{streamWindows}, limits.initial, m.recvMax))
}

func (m *mux) recvLimit() uint64 {
	return m.recvMax + max(uint64(connectionWindow), m.limits.conn) - m.limits.conn
}

// All paths and all clients of a listener share one wire rate. Reserve
// time after sending so a busy stream never holds the lock while pacing.
type rateLine struct {
	mu   sync.Mutex
	next time.Time
}

func (r *rateLine) reserve(now time.Time, bytes int, rate int64) time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	if floor := now.Add(-2 * time.Millisecond); r.next.Before(floor) {
		r.next = floor
	}
	r.next = r.next.Add(time.Duration(float64(bytes+ipv4UDPOverhead) * 8 * float64(time.Second) / float64(rate)))
	return r.next
}

const (
	windowStep = 8
	creditStep = 32
)

// Charge credit when a stream wins a packet. Between two messages from a
// reader it gets at most a quarter of the connection's remaining credit,
// so even several stopped readers leave room for new streams.
func (c *Conn) sendable() int {
	left := c.mux.sendMax - min(c.mux.sendMax, c.sent)
	end := min(c.sendMax, c.creditAt+(left+c.written-c.creditAt)/4)
	if end <= c.written {
		return 0
	}
	return int(min(uint64(c.output.Len()), min(left, end-c.written)))
}

func (m *mux) grant(id, limit uint64) {
	if id == 0 {
		m.peerTold = true
		m.sendMax = max(m.sendMax, limit)
		m.reschedule()
		return
	}
	c := m.streams[id]
	if c != nil && (!c.peerTold || limit >= c.sendMax) {
		c.peerTold, c.creditAt, c.sendMax = true, c.written, limit
		m.reschedule()
	}
}

type receiverCredit struct {
	contiguous, advertised uint64
	step, pace, previous   uint64
	sampled                time.Time
}

// A gap in the wire sequence is not a slow reader. Count bytes beyond
// it as progress only while the reader keeps up with the readable prefix.
func (c *Conn) progress() uint64 {
	if c.contiguous-c.read >= max(c.step, 1) {
		return c.read
	}
	return c.read + (c.high - c.contiguous)
}

func (c *Conn) sampleReader(now time.Time, trip time.Duration) {
	if trip <= 0 {
		return
	}
	if c.sampled.IsZero() {
		c.pace = c.limits.initial * (windowStep - 1) / (4 * windowStep)
		c.previous, c.sampled = c.progress(), now
		return
	}
	if rounds := now.Sub(c.sampled) / trip; rounds > 0 {
		current := max(c.previous, c.progress())
		c.pace = max((current-c.previous)/uint64(rounds), c.pace>>min(rounds, 63))
		c.previous, c.sampled = current, now
	}
}

func (c *Conn) readWindow() uint64 {
	if c.sampled.IsZero() {
		return c.limits.initial
	}
	w := 4 * c.pace
	first := uint64(initialPackets * c.packetSize())
	return min(c.limits.top, max(first, w+w/(windowStep-1)))
}

func (c *Conn) creditDue() bool {
	read := c.progress()
	if read >= c.advertised+c.step {
		return true
	}
	window := c.readWindow()
	return read+window >= c.recvMax+window/windowStep
}

func (m *mux) creditIncrement(consumed uint64) uint64 {
	held := m.received - min(m.received, consumed)
	free := m.limits.conn - min(m.limits.conn, held)
	return max(free/creditStep, 1)
}

func (m *mux) consume(n uint64) {
	m.consumed += n
	if m.consumed+m.limits.conn >= m.recvMax+m.creditIncrement(m.consumed) {
		m.reschedule()
	}
}

func (m *mux) updateCredit(now time.Time) {
	trip := initialRTT
	if m.main != nil {
		trip = m.main.trip()
	}
	step := m.creditIncrement(m.lastConsumed)
	m.lastConsumed = m.consumed
	for _, c := range m.live {
		if c.high == 0 || c.udp || c.fin || c.readClosed {
			continue
		}
		c.sampleReader(now, trip)
		c.step = step
		if c.creditDue() {
			c.advertised = c.progress()
			c.recvMax = max(c.recvMax, c.advertised+c.readWindow())
			m.sendReliable(appendInts([]byte{streamCredit}, c.id, c.recvMax))
		}
	}
	if limit := m.consumed + m.limits.conn; limit >= m.recvMax+m.creditIncrement(m.consumed) {
		m.recvMax = limit
		m.sendReliable(appendInts([]byte{streamCredit}, 0, limit))
	}
}
