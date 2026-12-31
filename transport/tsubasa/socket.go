package tsubasa

import (
	"errors"
	"net"
	"runtime"
	"syscall"
	"time"
)

// Deadline rules for underlying sockets, including those supplied by proxies.
// The Conn and PacketConn exposed to callers retain their usual semantics.
//
//   - When using read deadlines, ensure SetReadDeadline succeeds with a future
//     time before the first Read or ReadFrom. Some proxies cannot interrupt
//     a read started without a deadline.
//   - Use SetWriteDeadline only to bound writes. A timeout may break the
//     connection. Reuse it if it still works, but never rely on recovery.
//   - Set and clear read and write deadlines separately. Never use SetDeadline.

const udpBufferSize = 8 << 20

// setUDPBuffers leaves room for bursts on sockets that expose buffer setters.
func setUDPBuffers(pc net.PacketConn) {
	grow := func(set func(int) error) {
		for n := udpBufferSize; n >= 64<<10; n = n / 4 * 3 {
			if set(n) == nil {
				break
			}
		}
	}
	if c, ok := pc.(interface{ SetReadBuffer(int) error }); ok {
		grow(c.SetReadBuffer)
	}
	if c, ok := pc.(interface{ SetWriteBuffer(int) error }); ok {
		grow(c.SetWriteBuffer)
	}
}

// ICMP packet-too-big indications may arrive on the following read or
// write. They say nothing about whether the path still works.
func tooLarge(err error) bool {
	const wsaEMSGSIZE = syscall.Errno(10040)
	return errors.Is(err, syscall.EMSGSIZE) ||
		runtime.GOOS == "windows" && errors.Is(err, wsaEMSGSIZE)
}

// A path owns one writer. The session lock protects admission and the
// congestion window reservation, but is never held across socket I/O.
const pathQueueSize = 16

type pathWriter struct {
	queue          chan outboundFrame
	pending, bytes int
	waiting        time.Time
}

func (p *udpPath) full() bool {
	return p.writes.pending == pathQueueSize
}

func (p *udpPath) stopWriter() {
	if p.writes.queue != nil {
		close(p.writes.queue)
		p.writes = pathWriter{}
	}
}

func (s *session) stopWriters() {
	for _, p := range s.paths {
		if p != nil {
			p.stopWriter()
		}
	}
}

// The scheduler checks capacity before taking bytes out of a stream.
// Count the first frame even while the writer waits to acquire s.mu.
func (s *session) queueFrame(p *udpPath, frame outboundFrame) {
	w := &p.writes
	if w.queue == nil {
		w.queue = make(chan outboundFrame, pathQueueSize)
		s.writers.Add(1)
		go s.writePath(p, w.queue)
	}
	if w.pending == 0 {
		w.waiting = time.Now()
	}
	w.pending++
	w.bytes += frame.cost
	w.queue <- frame
}

func (s *session) writePath(p *udpPath, queue <-chan outboundFrame) {
	defer s.writers.Done()
	var buffers [pathQueueSize][]byte
	for frame := range queue {
		s.mu.Lock()
		link := s
		if d := s.drain; d != nil && d.old.paths[p.id] == p {
			link = d.old
		}
		// A returning client keeps its writer. Resolve the destination
		// under the lock so an in-flight batch keeps its original address.
		if current := link.paths[p.id]; current != nil && current.writes.queue == queue {
			p = current
		}
		if link.paths[p.id] != p || s.closed != nil && !s.ending {
			frame.buffer.release()
			for len(queue) > 0 {
				(<-queue).buffer.release()
			}
			s.mu.Unlock()
			return
		}
		// All producers hold s.mu. The first frame and the rest of the
		// queue form one batch, with no wait for more packets.
		n := 1 + len(queue)
		if w := &p.writes; w.queue == queue {
			full := p.full()
			if full || p.budget.credit > trialCredit && !p.budget.active {
				link.writable.wake()
			}
			if full || link.stalled&(1<<p.id) != 0 {
				s.reschedule()
			}
			w.pending, w.bytes = 0, 0
		}
		var packets [pathQueueSize][]byte
		batch := packets[:0]
		for i := 0; i < n; i++ {
			if i > 0 {
				frame = <-queue
			}
			b := link.prepare(buffers[i], p, frame)
			frame.buffer.release()
			if b == nil {
				continue
			}
			// Pre-sealed packets belong to their sender, never to the writer.
			if !frame.sealed {
				buffers[i] = b
			}
			batch = append(batch, b)
		}
		s.mu.Unlock()
		if err := p.writeBatch(batch, s.server != nil); err != nil {
			s.lostPath(p, err)
			return
		}
	}
}

// writeBatch sends one path's datagrams in order. Each slice is a separate
// packet and may be reused as soon as writeBatch returns. A failed WriteTo
// on a shared listener only drops that packet.
func (p *udpPath) writeBatch(packets [][]byte, shared bool) error {
	for _, b := range packets {
		for i := 0; i < 4; i++ {
			_, err := p.conn.WriteTo(b, p.remote)
			if err == nil || shared {
				break
			}
			if !tooLarge(err) {
				return err
			}
		}
	}
	return nil
}
