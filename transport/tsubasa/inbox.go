package tsubasa

import (
	"net"
	"sync"
	"time"
)

// Keep sockets reading while the session encodes or recovers a stripe.
// Only authenticated packets of an established link can queue.
// The session lock may be followed by the inbox lock, never the reverse.
type packetInbox struct {
	mu      sync.Mutex
	wire    *wire
	limit   uint64
	waiting []receivedPacket
	bytes   uint64
	spare   packetBuffers
	peak    int

	// The session takes a whole slice, then processes up to receiveTurn
	// packets at a time without holding the inbox lock.
	batch []receivedPacket
	next  int
}

type receivedPacket struct {
	wire   *wire
	from   *endpoint
	remote net.Addr
	at     time.Time
	plain  []byte
	buffer *packetBuffer
	number uint64
	path   byte
	fresh  bool
}

// A client binds before starting its readers. A server waits for the first
// stream to confirm the link. Queued packets keep their original link.
func (q *packetInbox) bind(s *session) {
	q.mu.Lock()
	if s == nil {
		q.wire = nil
		q.spare = packetBuffers{}
		q.waiting, q.batch = nil, nil
		q.bytes, q.next = 0, 0
	} else {
		q.wire = s.wire
		if limit := s.config.limits().conn; q.limit != limit {
			q.limit = limit
			q.spare = packetBuffers{limit: limit / 8}
			s.buffers = packetBuffers{limit: limit / 8}
		}
	}
	q.mu.Unlock()
}

func (s *session) trimBuffers(now time.Time) {
	q := &s.inbox
	q.mu.Lock()
	q.peak /= 2
	q.spare.trim()
	if len(q.waiting) == 0 && q.next == len(q.batch) && now.Sub(s.lastRead) >= time.Second {
		q.waiting, q.batch = nil, nil
		q.next, q.peak = 0, 0
		q.spare = packetBuffers{limit: q.spare.limit}
	}
	q.mu.Unlock()
	s.buffers.trim()
}

// Refill the reader when exchanging batches. It can then authenticate
// packets without touching the session's free list or waiting for repairs.
func (s *session) takePackets() {
	q := &s.inbox
	q.mu.Lock()
	q.batch, q.waiting = q.waiting, q.batch[:0]
	q.bytes, q.next = 0, 0
	q.peak = max(q.peak, len(q.batch))
	want := receiveTurn + 2*q.peak
	// Both lists share a single budget. Return any surplus as bursts shrink.
	s.buffers.limit = q.spare.limit
	for len(q.spare.free) > want {
		s.buffers.put(q.spare.pop())
	}
	for len(q.spare.free) < want && len(s.buffers.free) > 0 {
		q.spare.put(s.buffers.pop())
	}
	s.buffers.limit -= q.spare.bytes
	q.mu.Unlock()
}

// The caller holds the inbox lock. Authentication and replay protection
// must finish before a packet can take space in the receive window.
func (s *session) queuePacket(p receivedPacket, b []byte) bool {
	q := &s.inbox
	p.at = time.Now()
	var dst []byte
	var buf *packetBuffer
	if len(q.spare.free) > 0 {
		buf = q.spare.pop()
		dst = buf.data
	}
	plain, path, n, fresh := p.wire.openInto(dst, b)
	// A fixed packet count can turn a burst inside the advertised window
	// into loss and more repairs. Also bound the number of tiny packets.
	if plain == nil || q.bytes+uint64(len(plain)) > q.limit || len(q.waiting) >= receiveSpan {
		if buf != nil {
			q.spare.put(buf)
		}
		// A full queue still consumed the authenticated packet.
		return plain != nil
	}
	// Standalone datagrams transfer their backing array to the application.
	// Only stream packets have a bounded, internal ownership chain.
	if kind := plain[0] & frameTypeMask; kind == frameStream || kind == frameShortStream {
		if buf == nil {
			buf = &packetBuffer{owner: &s.buffers}
		}
		buf.data, buf.refs = plain, 1
		p.buffer = buf
	} else {
		// The caller must not see bytes left by a longer packet.
		plain = plain[:len(plain):len(plain)]
	}
	p.plain, p.path, p.number, p.fresh = plain, path, n, fresh
	q.waiting = append(q.waiting, p)
	q.bytes += uint64(len(plain))
	if len(q.waiting) == 1 {
		s.reschedule()
	}
	return true
}

func (s *session) processPackets() {
	q := &s.inbox
	for i := 0; i < receiveTurn && s.closed == nil; i++ {
		if q.next == len(q.batch) {
			s.takePackets()
			if len(q.batch) == 0 {
				return
			}
		}
		p := q.batch[q.next]
		q.batch[q.next] = receivedPacket{}
		q.next++
		var listener net.PacketConn
		if p.from != nil {
			if p.from.closed.Load() {
				p.buffer.release()
				continue
			}
			listener = p.from.pc
		}
		if p.wire == s.wire {
			// Without a mux a server can still move this packet to another
			// session. Leave its lifetime to the recipient in that case.
			if s.server != nil && len(s.muxes) == 0 {
				p.buffer = nil
			}
			s.receivePacket(p, listener)
		} else if d := s.drain; d != nil && p.wire == d.old.wire {
			s.latePacket(p)
		}
		p.buffer.release()
	}
	s.reschedule()
}
