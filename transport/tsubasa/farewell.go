package tsubasa

import (
	"bytes"
	"net"
	"time"

	"github.com/metacubex/randv2"
)

func (m *mux) reportTimes(l *lane) int {
	loss := m.lossFor(l, true, false)
	times := 1
	for miss := loss; miss > 1-repairChance && times < 16; miss *= loss {
		times++
	}
	return times
}

func reportGap(trip time.Duration) time.Duration {
	return min(20*time.Millisecond, max(2*time.Millisecond, trip/16))
}

// A stream connection can end while its link stays in use. Keep just the
// token for retransmission, never the buffered streams it used to own.
type farewell struct {
	link      *wire
	token     uint32
	remaining int
	gap       time.Duration
	next      time.Time
}

func (m *mux) terminate(err error) {
	trip := m.rx.trip
	if m.main != nil {
		trip = m.main.trip()
	}
	m.farewell = &farewell{link: m.wire, token: m.token, remaining: max(3, m.reportTimes(m.main)), gap: reportGap(trip)}
	m.stop(err)
	m.reschedule()
}

func (s *session) goneFrame(token uint32) []byte {
	m := mux{session: s, token: token}
	return m.streamFrame(appendReport(nil, bytes.Repeat([]byte{streamGone}, 1+randv2.IntN(40))))
}

func (s *session) sendGone(now time.Time, send func(*udpPath, []byte)) time.Time {
	f := s.farewell
	if f == nil || f.link != s.wire {
		s.farewell = nil
		return time.Time{}
	}
	if now.Before(f.next) {
		return f.next
	}
	for _, p := range s.paths {
		if p != nil {
			send(p, s.goneFrame(f.token))
		}
	}
	f.remaining--
	if f.remaining == 0 {
		s.farewell = nil
		return time.Time{}
	}
	f.next = now.Add(time.Duration(float64(f.gap) * (.5 + randv2.Float64())))
	return f.next
}

const closeTimeout = 500 * time.Millisecond

func (s *session) end() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed != nil {
		return
	}
	for _, m := range s.muxes {
		m.terminate(net.ErrClosed)
	}
	s.ending = true
	s.shutdown(net.ErrClosed)
}

// Farewells use the same writers as ordinary traffic. A stalled socket
// must not delay the last packets on any other path.
func (s *session) finishClose() {
	s.mu.Lock()
	if s.ending {
		s.sendFarewells()
	}
	s.stopWriters()
	s.mu.Unlock()

	// On an error, close the sockets before waiting for blocked writes.
	// A graceful close gives the writers time to flush their final packets.
	if s.ending {
		defer s.releaseSockets()
	} else {
		s.releaseSockets()
	}
	s.writers.Wait()
}

func (s *session) sendFarewells() {
	send := func(p *udpPath, data []byte) {
		if p.full() {
			return
		}
		b, err := s.wire.sealOn(nil, p.id, s.pad(data))
		if err != nil {
			return
		}
		if s.wire.mode == quic && s.wire.client && p.flow != [quicCIDSize]byte{} {
			copy(b[1:quicClientHeaderSize], p.flow[:])
		}
		s.queueFrame(p, outboundFrame{data: b, sealed: true})
	}
	for s.farewell != nil {
		next := s.sendGone(time.Now(), send)
		if !next.IsZero() {
			s.mu.Unlock()
			time.Sleep(time.Until(next))
			s.mu.Lock()
		}
	}
	for _, p := range s.paths {
		if p != nil {
			frame := make([]byte, 3+randv2.IntN(8))
			frame[0], frame[1] = frameKeepalive, keepOver
			send(p, frame)
		}
	}
}

// Shutdown notifies all clients before the caller closes the listening
// sockets. Each session sends its own farewells concurrently.
func (s *Server) Shutdown() {
	s.handshakeMu.Lock()
	s.closing = true
	s.mu.RLock()
	sessions := make([]*session, 0, len(s.sessions))
	for _, session := range s.sessions {
		sessions = append(sessions, session)
	}
	s.mu.RUnlock()
	s.handshakeMu.Unlock()
	if len(sessions) == 0 {
		return
	}
	// The listener owns these shared sockets. Return in time for the
	// caller to interrupt blocked WriteTo calls by closing them.
	timer := time.NewTimer(closeTimeout)
	defer timer.Stop()
	for _, session := range sessions {
		session.end()
	}
	for _, session := range sessions {
		select {
		case <-session.stopped:
		case <-timer.C:
			return
		}
	}
}
