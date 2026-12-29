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

// SetUDPBuffers leaves room for bursts on sockets that expose buffer setters.
func SetUDPBuffers(pc net.PacketConn) {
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
// Even a frame already picked up by the writer counts until it starts.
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
	// A write owns the ciphertext until it returns. Pre-sealed frames
	// belong to their sender and must never become scratch space.
	var buf []byte
	for frame := range queue {
		s.mu.Lock()
		link := s
		if d := s.drain; d != nil && d.old.paths[p.id] == p {
			link = d.old
		}
		if link.paths[p.id] != p || s.closed != nil && !s.ending {
			frame.buffer.release()
			s.mu.Unlock()
			return
		}
		w := &p.writes
		if w.queue == queue {
			full := p.full()
			if full {
				link.writable.wake()
			}
			if full || link.stalled&(1<<p.id) != 0 {
				s.reschedule()
			}
			w.pending--
			w.bytes -= frame.cost
			if w.pending > 0 {
				w.waiting = time.Now()
			}
		}
		b := link.prepare(buf, p, frame)
		frame.buffer.release()
		s.mu.Unlock()
		if b == nil {
			continue
		}
		if !frame.sealed {
			buf = b
		}
		if err := p.write(b); err != nil && p.conn != nil {
			s.lostPath(p, err)
			return
		}
	}
}

func (p *udpPath) write(data []byte) error {
	if p.conn == nil {
		_, err := p.listener.WriteTo(data, p.remote)
		return err
	}
	for i := 0; i < 4; i++ {
		_, err := p.conn.Write(data)
		if !tooLarge(err) {
			return err
		}
	}
	return nil
}
