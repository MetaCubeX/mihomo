package tsubasa

import (
	"math/bits"
	"net"
	"net/netip"
	"sort"
	"time"

	"github.com/metacubex/randv2"
)

const (
	flowIdle    = 29 * time.Second
	serverQuiet = flowIdle + flowIdle/16
	wakeBytes   = 100 << 10
)

// A returning flow has new UDP endpoints and a fresh connection ID, but
// keeps the session's traffic keys, sequence numbers and replay window.
type restingFlows struct {
	pending  uint16
	held     uint16
	first    byte
	target   [maxPaths]netip.AddrPort
	previous [maxPaths]*udpPath
	later    time.Time
	bytes    int
}

func (s *session) hasStreams() bool {
	for _, m := range s.muxes {
		if len(m.streams) > 0 {
			return true
		}
	}
	return false
}

func (s *session) mayRest() bool {
	return s.plan != nil && s.wire.mode == quic && s.wire.caps&capBack != 0 &&
		s.config.Rests && !s.hasStreams()
}

func (s *session) waitsForPeer() bool {
	if s.wire.mode == quic && s.wire.caps&capBack != 0 {
		return true
	}
	if s.server != nil {
		return len(s.muxes) > 0 || s.lastToken != 0
	}
	return len(s.muxes) > 0 && s.wire.caps&capWaits != 0
}

func (s *session) resting(now time.Time) bool {
	if s.server == nil || !s.waitsForPeer() {
		return false
	}
	quiet := s.config.Idle
	if s.wire.mode == quic && s.wire.caps&capBack != 0 {
		quiet = serverQuiet
	}
	return now.Sub(s.lastRead) > quiet
}

func (s *session) pauseFlows(now time.Time, mask uint16) {
	f := &s.rest
	if f.pending == 0 || s.activePaths != 0 && mask == s.openPaths() {
		f.first, f.bytes = s.steady, 0
	}
	for id, p := range s.paths {
		if p == nil || mask&(1<<id) == 0 {
			continue
		}
		f.pending |= 1 << id
		f.target[id] = addrPort(p.remote)
		f.previous[id] = p
		if p.kept {
			f.held |= 1 << id
		}
		s.removePath(p)
		s.workers.Add(1)
		go func(conn net.PacketConn) {
			defer s.workers.Done()
			_ = conn.Close()
		}(p.conn)
	}
	if s.activePaths != 0 {
		return
	}
	for _, m := range s.muxes {
		if len(m.packetConns) == 0 && len(m.streams) == 0 {
			m.stop(errSessionClosed)
		}
	}
	s.plan.trial = 0
	s.plan.initial = now
}

func (s *session) tendFlows(now, next time.Time) time.Time {
	plan, f := s.plan, &s.rest
	if plan == nil || s.wire.mode != quic || s.wire.peerCaps&capBack == 0 || plan.opening || plan.renew != nil || plan.gone || s.cal.running {
		return next
	}
	// Each port has its own idle timer, even while another path is busy.
	var over uint16
	for id, p := range s.paths {
		if p == nil {
			continue
		}
		if due := p.flowAt.Add(flowIdle); now.Before(due) {
			next = earlier(next, due)
		} else {
			over |= 1 << id
		}
	}
	if over != 0 {
		s.pauseFlows(now, over)
	}
	if f.pending == 0 || s.mayRest() || s.activePaths != 0 && f.bytes <= wakeBytes {
		return next
	}
	if now.Sub(s.epoch) >= sessionLifetime {
		plan.gone = true
		return next
	}
	if now.Before(f.later) {
		return earlier(next, f.later)
	}
	id := byte(bits.TrailingZeros16(f.pending))
	if f.pending&(1<<f.first) != 0 {
		id = f.first
	}
	s.dialPath(id, f.target[id], pathBack)
	f.later = now.Add(time.Duration(randv2.IntN(int(100 * time.Millisecond))))
	return next
}

func (s *session) countAwake(n int) {
	if f := &s.rest; f.pending != 0 && f.bytes <= wakeBytes && !s.behindHello() {
		f.bytes += n
		if f.bytes > wakeBytes {
			s.reschedule()
		}
	}
}

func (s *session) resumeFlow(p *udpPath, now time.Time) {
	f := &s.rest
	bit := uint16(1) << p.id
	p.kept = f.held&bit != 0
	s.rebind(p, f.previous[p.id], now)
	f.clear(p.id)
	s.lastKeep = now
	s.writable.wake()
}

func (f *restingFlows) clear(id byte) {
	bit := uint16(1) << id
	f.pending &^= bit
	f.held &^= bit
	f.previous[id] = nil
}

func (s *session) greetingSize(p *udpPath) int {
	if s.wire.mode != quic || p.greeted {
		return 0
	}
	p.greeted = true
	if s.wire.client {
		return 73
	}
	return s.greeting
}

// A returning flow on the same host only changes its UDP binding. The old
// address may still be used by a writer outside the session lock.
func (s *session) acceptPath(id byte, remote net.Addr, listener net.PacketConn, now time.Time) *udpPath {
	old := s.paths[id]
	p := newPath(id, remote, s.baseMTU, now)
	p.warmup = s.wire.initialShortPackets()
	p.conn = listener
	to := addrPort(remote)
	back := to.IsValid() && s.returning[id] == to
	if back {
		s.returning[id] = netip.AddrPort{}
	}
	if back && old != nil && addrPort(old.remote).Addr() == to.Addr() {
		s.rebind(p, old, now)
	} else {
		s.replacePath(p, old, now, back)
	}
	return p
}

// Retain the most recently active sleeping sessions. The handshake lock
// keeps session IDs stable, but no server map lock is held while taking a
// session lock.
func (s *Server) trimResting(now time.Time, full bool) {
	type sleeper struct {
		link *session
		last time.Time
		cost int64
	}
	s.mu.RLock()
	var links []*session
	for id, link := range s.sessions {
		if link.wire.id == id {
			links = append(links, link)
		}
	}
	s.mu.RUnlock()
	var asleep []sleeper
	for _, link := range links {
		if full {
			link.mu.Lock()
		} else if !link.mu.TryLock() {
			continue
		}
		if link.closed == nil && link.resting(now) {
			cost := int64(256 << 10)
			for _, m := range link.muxes {
				cost += int64(len(m.streams)) * (32 << 10)
			}
			asleep = append(asleep, sleeper{link, link.lastRead, cost})
		}
		link.mu.Unlock()
	}
	if len(asleep) == 0 {
		return
	}
	sort.Slice(asleep, func(i, j int) bool { return asleep[i].last.After(asleep[j].last) })
	keep := len(asleep) / 2
	if !full {
		budget := int64(64 << 20)
		keep = 0
		for keep < len(asleep) && asleep[keep].cost <= budget {
			budget -= asleep[keep].cost
			keep++
		}
	}
	for _, entry := range asleep[keep:] {
		link := entry.link
		link.mu.Lock()
		if link.closed == nil && link.resting(now) {
			s.mu.Lock()
			delete(s.sessions, link.wire.id)
			s.mu.Unlock()
			link.shutdown(errSessionClosed)
		}
		link.mu.Unlock()
	}
}

func (s *session) rebind(p, old *udpPath, now time.Time) {
	old.stopWriter()
	p.pathMetrics = old.pathMetrics
	p.probeQueued = false
	p.mtu.requeue(now)
	s.savedPaths[p.id] = nil
	s.paths[p.id] = p
	for _, m := range s.muxes {
		if l := m.lanes[p.id]; l != nil && l.udpPath == old {
			l.udpPath = p
		}
	}
	s.selectPaths()
	s.pathChanged()
}
