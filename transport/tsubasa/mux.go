package tsubasa

import (
	"bytes"
	"errors"
	"net"
	"strings"
	"time"
)

const (
	streamWindow     = 8 << 20
	connectionWindow = 32 << 20
	maxStreams       = 4096
	maxAckEvery      = 8
	maxAckDelay      = 5 * time.Millisecond
)

var (
	errTooManyStreams   = errors.New("tsubasa: too many open streams")
	ErrDatagramTooLarge = errors.New("tsubasa: datagram too large")
)

type retiredStream struct {
	at   time.Time
	high uint64
}

// The mux and its streams share the session lock. The client allocates odd stream IDs.
type mux struct {
	input []streamPacket
	*session
	token       uint32
	peerKnows   bool
	measured    streamMeasurement
	nextID      uint64
	streams     map[uint64]*Conn
	live        []*Conn // dense list for window updates and aging, maintained with streams
	packetConns map[*PacketConn]struct{}
	retired     map[uint64]retiredStream
	gone        []uint64
	tx          sender
	scheduler
	rx                          receiver
	limits                      streamLimits
	peerWindow                  uint64
	peerTold                    bool
	sendMax, sent               uint64
	recvMax, received, consumed uint64
	lastConsumed                uint64
	ackSeq                      uint64
	ackEvery                    int
	ackDelay                    time.Duration
	queuedBytes                 int
	err                         error
}

func (s *session) newMux(token uint32) *mux {
	limits := s.config.limits()
	m := &mux{
		limits:      limits,
		session:     s,
		token:       token,
		nextID:      1,
		streams:     make(map[uint64]*Conn),
		retired:     make(map[uint64]retiredStream),
		packetConns: make(map[*PacketConn]struct{}),

		peerWindow: streamWindow,
		sendMax:    connectionWindow,
		recvMax:    limits.conn,
		ackEvery:   maxAckEvery,
		ackDelay:   maxAckDelay,
	}
	m.rx.window = limits.conn
	m.tx.disableTailRepair = s.config.DisableTailRepair
	s.muxes[token] = m
	if limits.initial != streamWindow || limits.conn != connectionWindow {
		m.sendReliable(appendInts([]byte{streamWindows}, limits.initial, limits.conn))
	}
	if s.server != nil {
		s.inbox.bind(s)
		m.measured.from = addrPort(s.remote).Addr()
		if p := s.paths[s.steady]; p != nil && p.tx.rate.resume == nil && !p.tx.rate.filled {
			p.tx.rate.resume = s.server.resumeRate(s.identity, m.measured.from, time.Now())
		}
		s.server.mu.Lock()
		if s.server.streams == nil {
			s.server.streams = make(map[streamKey]*mux)
		}
		s.server.streams[streamKey{s.identity, token}] = m
		s.server.mu.Unlock()
	}
	return m
}

func (m *mux) stop(err error) {
	if m.err != nil {
		return
	}
	m.err = err
	for _, p := range m.input {
		p.buffer.release()
	}
	m.input = nil
	m.saveRate(time.Now())
	m.remember()
	for _, c := range m.streams {
		c.readable.wake()
		c.discardOutput()
	}
	for pc := range m.packetConns {
		pc.readable.wake()
	}
	m.writable.wake()
	delete(m.muxes, m.token)
	m.lastToken, m.tokenUntil = m.token, time.Now().Add(time.Second)
	if m.server != nil {
		m.server.mu.Lock()
		key := streamKey{m.identity, m.token}
		if m.server.streams[key] == m {
			delete(m.server.streams, key)
		}
		m.server.mu.Unlock()
	}
}

func (m *mux) newStream(id uint64) *Conn {
	c := &Conn{mux: m, id: id, sendMax: m.peerWindow, recvMax: m.limits.initial, active: time.Now()}
	c.step = m.limits.conn / creditStep
	c.index = len(m.live)
	m.live = append(m.live, c)
	m.streams[id] = c
	return c
}

func (m *mux) open(target string) (*Conn, error) {
	if m.err != nil {
		return nil, m.err
	}
	if len(m.streams) >= maxStreams || len(m.tx.ready) >= maxStreams || m.nextID >= numberLimit {
		return nil, errTooManyStreams
	}
	udp := strings.HasPrefix(target, "udp:")
	if udp && m.wire.caps&capDatagram == 0 {
		return nil, ErrNoDatagrams
	}
	c := m.newStream(m.nextID)
	m.nextID += 2
	c.opened, c.udp = true, udp
	b := appendInts([]byte{streamOpen}, c.id)
	c.opening = append(append(b, byte(len(target))), target...)
	c.queue()
	if m.err != nil {
		return nil, m.err
	}
	return c, nil
}

// Late DATA returns connection credit once even after the stream is gone.
// Keep at least the last 1024 stream IDs, and all IDs from the last minute.
func (m *mux) forget(id, high uint64) {
	if c := m.streams[id]; c != nil {
		c.expectReply(false)
		last := len(m.live) - 1
		m.live[c.index] = m.live[last]
		m.live[c.index].index = c.index
		m.live[last] = nil
		m.live = m.live[:last]
		delete(m.streams, id)
	}
	if len(m.streams) == 0 {
		m.tx.probeIn = 0
	}
	if id&1 == 0 || id >= numberLimit {
		return
	}
	r, ok := m.retired[id]
	if !ok {
		m.gone = append(m.gone, id)
		r.at = time.Now()
	}
	r.high = max(high, r.high)
	m.retired[id] = r
}

func (m *mux) lateData(id, end uint64) {
	r, ok := m.retired[id]
	if !ok || end <= r.high || m.received > m.recvLimit() || end-r.high > m.recvLimit()-m.received {
		return
	}
	n := end - r.high
	r.high = end
	m.retired[id] = r
	m.received += n
	m.consume(n)
}

func (m *mux) peerStream(id uint64) *Conn {
	if c := m.streams[id]; c != nil {
		return c
	}
	if m.wire.client || id&1 == 0 || id >= numberLimit {
		return nil
	}
	if _, retired := m.retired[id]; retired {
		return nil
	}
	if len(m.streams) >= maxStreams {
		m.forget(id, 0)
		m.sendReliable(append(appendInts([]byte{streamReset}, id), resetRejected))
		return nil
	}
	return m.newStream(id)
}

func (m *mux) accept(c *Conn, address string) {
	if c.opened || m.wire.client {
		return
	}
	target := strings.TrimPrefix(address, "udp:")
	c.udp = target != address
	if checkTarget(address) != nil || c.udp && m.wire.caps&capDatagram == 0 || m.handler == nil {
		c.reset(errMalformed)
		return
	}
	c.opened = true
	network := "tcp"
	if c.udp {
		network = "udp"
	}
	go m.handler(network, target, c)
}

// All packets that were already waiting when the turn began share an
// arrival timestamp. A long burst must not delay the reverse path's ACKs.
func (m *mux) queueInput(p streamPacket) {
	if m.err != nil || len(m.input) >= receiveSpan {
		return
	}
	p.buffer.retain()
	m.input = append(m.input, p)
}

func (m *mux) processInput(now time.Time) {
	n := min(len(m.input), receiveTurn)
	for i := 0; i < n; i++ {
		p := m.input[i]
		m.input[i] = streamPacket{}
		m.handle(p, now)
		p.buffer.release()
		if m.err != nil {
			return
		}
	}
	if n == len(m.input) {
		m.input = m.input[:0]
	} else {
		m.input = m.input[n:]
		m.reschedule()
	}
}

func (m *mux) handle(p streamPacket, now time.Time) {
	m.tx.lastReceived = now
	if p.gone {
		m.stop(errSessionClosed)
		return
	}
	if p.ack != nil {
		m.acknowledge(p.ack, now)
	}
	if p.number == 0 || m.err != nil {
		return
	}
	m.rx.trip = initialRTT
	if m.main != nil {
		m.rx.trip = m.main.trip()
	} else if path := m.paths[p.path]; path != nil && path.tx.rtt > 0 {
		m.rx.trip = path.tx.rtt
	}
	for i, f := range m.rx.accept(p, now) {
		if m.err != nil {
			return
		}
		switch f.kind {
		case streamWindows:
			if f.id == 0 || f.offset == 0 {
				continue
			}
			for _, c := range m.streams {
				if !c.peerTold {
					c.sendMax = f.id
				}
			}
			m.peerWindow = f.id
			if !m.peerTold {
				m.sendMax = f.offset
			}
			m.reschedule()
		case streamCredit:
			m.grant(f.id, f.offset)
		case streamAckRate:
			if f.seq > m.ackSeq {
				m.ackSeq = f.seq
				m.ackEvery = int(min(max(f.id, 1), maxAckEvery))
				m.ackDelay = time.Duration(min(f.offset, uint64(maxAckDelay/time.Microsecond))) * time.Microsecond
			}
		case streamOpen:
			if c := m.peerStream(f.id); c != nil {
				m.accept(c, string(f.data))
			}
		case streamData:
			if c := m.peerStream(f.id); c != nil {
				// Recovered frames follow the received ones and own their data.
				var buf *packetBuffer
				if i < len(p.frames) {
					buf = p.buffer
				}
				c.receive(f.offset, f.data, f.fin, buf)
				if m.wire.client && !c.udp && i < len(p.frames) {
					m.tx.expectMore(len(p.body), f.fin)
				}
				if c.pc != nil && f.fin {
					c.closeWrite()
					c.finish(net.ErrClosed)
				}
			} else {
				m.lateData(f.id, f.offset+uint64(len(f.data)))
			}
		case streamDatagram:
			// The stripe may still need the frame to reconstruct a peer.
			m.datagram(f.id, bytes.Clone(f.data))
		case streamReset:
			m.peerReset(f.id, f.code)
		}
	}
	if m.rx.immediate || m.rx.pending >= m.ackEvery && !m.reportsQueued() || m.ackDelay == 0 {
		m.rx.immediate = true
	} else if due := now.Add(m.ackDelay); m.rx.pending > 0 && (m.rx.ackAt.IsZero() || due.Before(m.rx.ackAt)) {
		m.rx.ackAt = due
	}
}

func (m *mux) peerReset(id uint64, code byte) {
	if c := m.streams[id]; c != nil {
		c.discardOutput()
		m.forget(id, c.high)
		err := &ResetError{Code: code}
		if !c.opened {
			// Data can precede OPEN. No reader will ever own this queue.
			c.finish(err)
			return
		}
		// Return the entire credit now, including gaps that can never be
		// filled. The reader still owns the contiguous bytes and datagrams.
		m.consume(c.high - c.read)
		for n := len(c.segments); n > 0 && c.segments[n-1].offset >= c.contiguous; n-- {
			c.segments[n-1].buffer.release()
			c.segments[n-1] = segment{}
			c.segments = c.segments[:n-1]
		}
		c.setClosed(err)
		return
	}
	if !m.wire.client {
		m.forget(id, 0)
	}
}

func (m *mux) reported(now time.Time, l *lane, reports uint16) {
	r := &m.rx
	if r.pending > 0 {
		m.lastReports = reports
		r.repeat = max(r.repeat, m.reportTimes(l))
	}
	if r.wide {
		r.lastWide = now
	}
	r.pending, r.immediate, r.ackAt = 0, false, time.Time{}
	r.whole, r.repeat = max(0, r.whole-1), max(0, r.repeat-1)
	if r.whole > 0 || r.repeat > 0 {
		r.ackAt = now.Add(reportGap(r.trip))
		m.reschedule()
	}
}

func (m *mux) datagram(id uint64, b []byte) {
	if m.err != nil || m.wire.caps&capDatagram == 0 || len(b) > maxDatagram {
		return
	}
	c := m.peerStream(id)
	if c == nil || c.opened && !c.udp || c.readClosed {
		return
	}
	c.active = time.Now()
	c.enqueueDatagram(b)
}

func (m *mux) expire(now time.Time) {
	for len(m.gone) > 1024 && now.Sub(m.retired[m.gone[0]].at) > time.Minute {
		delete(m.retired, m.gone[0])
		m.gone = m.gone[1:]
	}
	for _, c := range m.streams {
		if !c.opened && now.Sub(c.active) > handshakeTimeout {
			c.reset(net.ErrClosed)
		} else if c.udp && c.closed == nil && now.Sub(c.active) > idleTimeout {
			c.closeWrite()
			c.finish(net.ErrClosed)
		}
	}
}
