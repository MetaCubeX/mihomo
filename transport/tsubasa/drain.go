package tsubasa

import "time"

// A replacement has fresh packet numbers and its own datagram decoder.
// Only the stream connection is shared during the two-second overlap.
// Both links are protected by the active session's mutex.
type drainingLink struct {
	old       *session
	start     time.Time
	again     int
	lastProof time.Time
}

const drainTime = 2 * time.Second

func (s *session) startDrain(now time.Time) {
	s.finishDrain()
	old := &session{
		linkState: s.linkState, config: s.config, identity: s.identity, muxes: make(map[uint32]*mux, len(s.muxes)),
		done:     make(chan struct{}),
		schedule: make(chan struct{}, 1),
	}
	for token, m := range s.muxes {
		old.muxes[token] = m
	}
	s.drain = &drainingLink{old: old, start: now}
	if old.group != nil && len(old.group.packets) > 0 {
		old.group.finish(old, now, false)
	}
	if old.along != nil {
		old.along.encoder.flush(old, now.Add(udpLate), now.Add(time.Second))
	}
}

func (s *session) finishDrain() {
	d := s.drain
	if d == nil {
		return
	}
	s.drain = nil
	d.old.stopWriters()
	if s.server != nil {
		s.server.mu.Lock()
		if id := d.old.wire.id; s.server.sessions[id] == s {
			delete(s.server.sessions, id)
		}
		s.server.mu.Unlock()
	} else {
		d.old.discard()
	}
}

func (s *session) announceMove(now time.Time) {
	d := s.drain
	if d == nil || !s.wire.client {
		return
	}
	old := *d.old.wire
	old.mode = raw
	proof, err := old.sealOn(nil, d.old.steady, be.AppendUint32([]byte{frameKeepalive, keepMoved}, s.wire.id))
	if err == nil {
		s.declare(fieldPlace, proof)
		s.emit([]byte{frameKeepalive})
		d.lastProof = now
	}
}

// The proof is itself a packet on the old link. Check the authenticated
// destination ID and freshness before retaining measurements.
func (s *session) movedFrom(proof []byte) {
	if s.server == nil || len(proof) < 4 {
		return
	}
	id := be.Uint32(proof)
	s.server.mu.RLock()
	old := s.server.sessions[id]
	s.server.mu.RUnlock()
	if old == nil || old == s || old.identity != s.identity || !old.mu.TryLock() {
		return
	}
	defer old.mu.Unlock()
	if old.closed != nil || old.wire.id != id || s.linkSerial <= old.linkSerial {
		return
	}
	w := *old.wire
	w.mode = raw
	plain, _, _, _ := w.open(proof)
	body, _, ok := splitFrame(plain)
	if ok && plain[0]&frameTypeMask == frameKeepalive && len(body) >= 1+sessionIDSize &&
		body[0] == keepMoved && be.Uint32(body[1:]) == s.wire.id {
		s.inheritLink(old)
	}
}

func (s *session) drainDue(now, next time.Time) time.Time {
	d := s.drain
	if d == nil {
		return next
	}
	d.old.order.release(now, d.old.deliverDatagram)
	if d.old.group != nil {
		next = d.old.group.flush(d.old, now, next)
		next = d.old.scanGroups(now, next)
	}
	next = earlier(next, d.old.order.due)
	if d.old.along != nil {
		next = d.old.along.encoder.flush(d.old, now, next)
		next = d.old.along.decoder.requestMore(d.old, now, next)
	}
	end := d.start.Add(drainTime)
	if !now.Before(end) {
		s.finishDrain()
		return next
	}
	if s.wire.client {
		retry := [...]time.Duration{150 * time.Millisecond, 600 * time.Millisecond}
		for d.again < len(retry) {
			at := d.start.Add(retry[d.again])
			if now.Before(at) {
				return earlier(next, at)
			}
			s.announceMove(now)
			d.again++
		}
	}
	return earlier(next, end)
}

func (s *session) receiveLate(packet []byte, now time.Time) bool {
	d := s.drain
	if d == nil || now.Sub(d.start) >= drainTime {
		return false
	}
	plain, path, _, _ := d.old.wire.open(packet)
	return s.latePacket(receivedPacket{plain: plain, path: path, at: now})
}

func (s *session) latePacket(packet receivedPacket) bool {
	plain, path, now := packet.plain, packet.path, packet.at
	d := s.drain
	old := d.old
	body, _, ok := splitFrame(plain)
	if !ok {
		return false
	}
	kind := plain[0] & frameTypeMask
	switch kind {
	case frameStream, frameShortStream:
		// A late packet can only belong to a connection still open.
		if old.paths[path] != nil && (kind == frameShortStream ||
			len(body) >= streamHeaderSize-1 && old.muxes[be.Uint32(body[2:])] != nil) {
			old.receiveStream(path, kind, body, now, packet.buffer)
		}
	case frameNack:
		old.answerNack(body, now)
	case frameData, frameShortData, frameFragment:
		old.receiveData(kind, body, now)
	case frameFECData, frameFECRepair, frameShortFECData, frameShortFECRepair:
		old.receiveFEC(kind, body, now)
	case frameSource, frameRepair:
		if old.along != nil {
			old.receiveProtected(kind, body, now)
		}
	}
	if carriesTraffic(kind) && kind != frameStream && kind != frameShortStream && now.Sub(d.lastProof) > 100*time.Millisecond {
		s.announceMove(now)
	}
	s.reschedule()
	return true
}

func (s *session) answerNack(body []byte, now time.Time) {
	if s.along != nil {
		s.along.encoder.answer(s, body, now)
	} else if s.group != nil && s.group.history != nil {
		s.group.history.answer(s, body, now)
	}
}
