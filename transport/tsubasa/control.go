package tsubasa

import (
	"bytes"
	"math"
	"math/bits"
	"net"
	"time"
)

const (
	fieldReport         = 1
	fieldSeen           = 2
	fieldShortReport    = 5
	fieldFEC            = 0x10
	fieldSizes          = 0x11
	fieldCarry          = 0x12
	fieldPorts          = 0x13
	fieldPlace          = 0x16
	fieldReportInterval = 0x17
	fieldCredit         = 0x1a
	lastDeclaration     = fieldCredit

	carryPathMask = 0x3f
	carryFew      = 0x40 // Limit paths even when alternate addresses share a port.
	reportWait    = 20 * time.Millisecond

	fieldHeaderSize        = 1 + 1 // tag, length
	fieldsLengthSize       = 2     // trailer after all fields
	declarationVersionSize = 2
	seenEntrySize          = 1 + declarationVersionSize
	pathReportBodySize     = 1 + 4*8 + 4 // path, four counters, ACK delay
	pathReportSize         = fieldHeaderSize + pathReportBodySize
	shortReportBodySize    = 1 + 4*3 + 4 // path, four 24-bit values, byte count
	shortReportSize        = fieldHeaderSize + shortReportBodySize
	shortReportMask        = 1<<24 - 1
	maxReportHold          = math.MaxUint32 * time.Microsecond
	reportBitmapSize       = 2 * 8 // two uint64s
	reportBitmapBits       = 8 * reportBitmapSize
)

func splitFrame(p []byte) (body, fields []byte, ok bool) {
	if len(p) == 0 {
		return nil, nil, false
	}
	if p[0]&flagFields == 0 {
		return p[1:], nil, true
	}
	if len(p) < 1+fieldsLengthSize {
		return nil, nil, false
	}
	end := len(p) - fieldsLengthSize
	start := end - int(be.Uint16(p[end:]))
	if start < 1 {
		return nil, nil, false
	}
	return p[1:start], p[start:end], true
}

type pathCounters struct {
	counter, packets, bytes uint64
	highestAt               time.Time
	recent                  [2]uint64
}

type pathStats struct {
	pathCounters
	lastReport    time.Time
	reportedBytes uint64
	probed        bool
	loss          inputLoss
	epoch         time.Time
}

func (p *pathStats) add(counter uint64, n int, now time.Time) {
	if counter > p.counter || p.packets == 0 {
		d := counter - p.counter
		if d >= 64 {
			p.recent[1], p.recent[0] = p.recent[0]<<(d-64), 0
		} else {
			p.recent[1] = p.recent[1]<<d | p.recent[0]>>(64-d)
			p.recent[0] <<= d
		}
		p.highestAt, p.counter = now, counter
	}
	if age := p.counter - counter; age < reportBitmapBits {
		p.recent[age/64] |= 1 << (age % 64)
	}
	p.packets++
	p.loss.record(p.counter&(numberLimit-1), p.packets, now)
	p.bytes += uint64(n)
}

func (s *session) pathReportSize() int {
	if s.wire.caps&capShortReport != 0 {
		return shortReportSize
	}
	return pathReportSize
}

func (p *pathStats) appendReport(b []byte, path byte, now time.Time, limit int, caps uint64) []byte {
	start := len(b)
	at := p.highestAt.Sub(p.epoch).Microseconds()
	held := max(now.Sub(p.highestAt).Microseconds(), 0)
	if caps&capShortReport != 0 {
		b = append(b, fieldShortReport, shortReportBodySize, path)
		b = append24(b, uint32(p.counter))
		b = append24(b, uint32(p.packets))
		b = be.AppendUint32(b, uint32(p.bytes))
		b = append24(b, uint32(at))
		b = append24(b, uint32(min(held, shortReportMask)))
	} else {
		b = append(b, fieldReport, pathReportBodySize, path)
		b = be.AppendUint64(b, p.counter)
		b = be.AppendUint64(b, p.packets)
		b = be.AppendUint64(b, p.bytes)
		b = be.AppendUint64(b, uint64(at))
		b = be.AppendUint32(b, uint32(min(held, math.MaxUint32)))
	}
	p.lastReport, p.reportedBytes = now, p.bytes
	if p.probed && len(b)+reportBitmapSize <= limit {
		b[start+1] += reportBitmapSize
		b = be.AppendUint64(be.AppendUint64(b, p.recent[0]), p.recent[1])
		p.probed = false
	}
	return b
}

// A short report carries the low bits of a cumulative value. Sign-extend
// the difference to pick the closest value, rounding ties down.
func expandReport(low, reference uint64, width uint) uint64 {
	shift := 64 - width
	return reference + uint64(int64((low-reference)<<shift)>>shift)
}

func (s *session) readReport(tag byte, v []byte, now time.Time) {
	r := cursor{b: v}
	id := r.u8()
	if id >= maxPaths || s.paths[id] == nil {
		return
	}
	p := s.paths[id]
	q := &p.tx
	var a deliverySample
	if tag == fieldShortReport {
		if s.wire.caps&capShortReport == 0 || len(v) < shortReportBodySize || q.next == 0 {
			return
		}
		// Only a counter already sent on this path can be acknowledged.
		last := q.next - 1
		a.number = last - ((last - uint64(r.u24())) & shortReportMask)
		a.packets = expandReport(uint64(r.u24()), a.number-q.last.number+q.last.packets, 24)
		a.bytes = expandReport(uint64(r.u32()), q.last.bytes, 32)
		at, held := r.u24(), r.u24()
		expected := now.Sub(s.epoch) + s.peerOffset
		if held == shortReportMask {
			a.hold = maxReportHold
		} else {
			a.hold = time.Duration(held) * time.Microsecond
			expected -= a.hold
		}
		a.arrived = time.Duration(expandReport(uint64(at), uint64(expected.Microseconds()), 24)) * time.Microsecond
	} else {
		if len(v) < pathReportBodySize {
			return
		}
		counter := r.u64()
		if counter>>packetNumberBits != s.wire.keys.phase>>packetNumberBits|uint64(id) {
			return
		}
		a.number = counter & (numberLimit - 1)
		a.packets, a.bytes = r.u64(), r.u64()
		a.arrived = time.Duration(r.u64()) * time.Microsecond
		a.hold = time.Duration(r.u32()) * time.Microsecond
	}
	if a.number < max(q.first, p.budget.first) || a.number >= q.next || a.packets == 0 ||
		a.packets > a.number+1 || a.bytes > (a.number+1)*maxPacketSize {
		return
	}
	settled := p.budget.settled
	if a.number >= q.last.number && a.packets >= q.last.packets && a.bytes >= q.last.bytes {
		if tag == fieldShortReport && a.hold < maxReportHold {
			s.peerOffset = a.arrived + a.hold - now.Sub(s.epoch)
		}
		s.feedback(p, a, r.b, now)
	}
	// An ordinary report can overtake the one carrying the probe bitmap.
	// That bitmap still answers the question about the previous flow.
	if p.prior != nil && p.budget.settled {
		s.confirmFlow(p, a.number, r.b)
		// Lift the provisional limit on the first report even if its
		// bitmap was lost. A late bitmap may refine the estimate.
		if !settled || p.prior == nil {
			s.setCredit(id, p.choice.credit)
		}
	}
}

// Declarations are versioned independently. A lost acknowledgement must
// not permanently leave a client unaware of the other listening ports.
type declaration struct {
	version      uint16
	value        []byte
	first, retry time.Time
	tries        int
}

func (s *session) declarationDelay() time.Duration {
	trip := s.controlRTT
	if trip == 0 {
		trip = s.handshakeRTT
	}
	return max(2*trip, 20*time.Millisecond)
}

func (d *declaration) sent(now time.Time, delay time.Duration) {
	if d.tries == 0 {
		d.first = now
	}
	d.tries++
	d.retry = now.Add(delay << min(d.tries-1, 6))
}

func (s *session) requestReports() {
	s.declare(fieldReportInterval, be.AppendUint32(nil, uint32(s.wantReports.Microseconds())))
}

func (s *session) declare(tag byte, value []byte) {
	d := s.declarations[tag]
	if d == nil {
		d = &declaration{}
		s.declarations[tag] = d
	} else if bytes.Equal(d.value[declarationVersionSize:], value) {
		return
	}
	d.version++
	d.value = append(be.AppendUint16(nil, d.version), value...)
	d.tries = 0
	d.retry = time.Now().Add(5 * time.Millisecond)
	s.reschedule()
}

// Declarations and path reports share one trailer. A report for the
// outgoing path takes precedence over reports for the other paths.
func (s *session) attachFields(b []byte, path *udpPath, reports uint16, now time.Time) []byte {
	if b[0]&frameTypeMask == frameProbe {
		return b
	}
	start, limit := len(b), s.payloadLimit()-fieldsLengthSize
	// Piggybacked reports must not push a short frame into the drop
	// window. Short frames cannot distinguish trailing padding from data.
	if carriesTraffic(b[0]&frameTypeMask) && start+s.wire.overhead() < s.avoidLow {
		limit = min(limit, s.avoidLow-1-s.wire.overhead()-fieldsLengthSize)
	}
	if n := seenEntrySize * bits.OnesCount16(s.seen); n != 0 && start+fieldHeaderSize+n <= limit {
		b = append(b, fieldSeen, byte(n))
		for s.seen != 0 {
			tag := byte(bits.TrailingZeros16(s.seen)) + fieldFEC
			s.seen &= s.seen - 1
			b = be.AppendUint16(append(b, tag), s.declared[tag])
		}
	}
	for tag := byte(fieldFEC); tag <= lastDeclaration; tag++ {
		d := s.declarations[tag]
		if d == nil || d.retry.IsZero() || len(b)+len(d.value)+fieldHeaderSize > limit {
			continue
		}
		b = appendField(b, tag, d.value)
		if d.tries == 0 {
			d.sent(now, s.declarationDelay())
		}
	}
	s.owed |= reports
	for size := s.pathReportSize(); s.owed != 0 && len(b)+size <= limit; {
		id := path.id
		if s.owed&(1<<id) == 0 {
			id = byte(bits.TrailingZeros16(s.owed))
		}
		s.owed &^= 1 << id
		p := s.paths[id]
		if p == nil || p.rx.packets == 0 {
			continue
		}
		b = p.rx.appendReport(b, id, now, limit, s.wire.caps)
	}
	if s.owed != 0 {
		s.tellAt = now
		s.reschedule()
	} else if s.seen == 0 {
		s.tellAt = time.Time{}
	}
	if len(b) == start {
		return b
	}
	b[0] |= flagFields
	return be.AppendUint16(b, uint16(len(b)-start))
}

func (s *session) retryDeclarations(now, next time.Time) time.Time {
	sent := false
	if !s.tellAt.IsZero() {
		if now.Before(s.tellAt) {
			next = earlier(next, s.tellAt)
		} else {
			var p *udpPath
			if s.owed != 0 {
				p = s.paths[bits.TrailingZeros16(s.owed)]
			}
			if !s.emitOn(p, []byte{frameNone}) {
				return earlier(next, now.Add(time.Millisecond))
			}
			sent, s.tellAt = true, time.Time{}
		}
	}
	for _, d := range s.declarations[fieldFEC:] {
		if d == nil || d.retry.IsZero() {
			continue
		}
		if !now.Before(d.retry) {
			if !sent && !s.emit([]byte{frameNone}) {
				return earlier(next, now.Add(time.Millisecond))
			}
			sent = true
			d.sent(now, s.declarationDelay())
		}
		next = earlier(next, d.retry)
	}
	return next
}

func (s *session) updatePorts(removed net.PacketConn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if removed != nil {
		for _, p := range s.paths {
			if p != nil && p.conn == removed {
				s.removePath(p)
			}
		}
	}
	if _, ok := s.declared[fieldCarry]; ok && s.closed == nil {
		s.announcePorts()
		s.emit([]byte{frameNone})
	}
}

func (s *session) announcePorts() {
	var value []byte
	for _, port := range s.server.ports(addrPort(s.local).Port()) {
		value = be.AppendUint16(value, port)
	}
	if len(value) > 0 {
		s.declare(fieldPorts, value)
	}
}

// A keepalive or a stream packet which will be acknowledged soon can
// carry the answer back with that ACK. An explicit question never waits.
func (s *session) receiveFields(p *udpPath, flags byte, body, fields []byte, now time.Time) {
	kind, want := flags&frameTypeMask, flags&flagWantReport != 0
	stream := kind == frameStream || kind == frameShortStream
	if stream && s.reportInterval == 0 {
		s.reportInterval = reportEvery
	}
	r := &p.rx
	due := kind != frameNone && worthReporting(now.Sub(r.lastReport), s.reportInterval, r.bytes-r.reportedBytes)
	if want || due {
		s.owed |= 1 << p.id
	}
	fresh, repeated := s.fields(fields, now)
	soon := kind == frameKeepalive || fresh && stream && elicitsAck(kind, body)
	if want || due && kind != frameKeepalive || fresh && !soon || repeated && kind == frameNone {
		if s.emitOn(p, []byte{frameNone}) {
			return
		}
	} else if !due && !fresh {
		return
	}
	if s.tellAt.IsZero() {
		s.tellAt = now.Add(reportWait)
		s.reschedule()
	}
}

func streamContent(kind byte, body []byte) ([]byte, int) {
	r := cursor{b: body}
	if kind == frameStream {
		n := r.u16()
		r.u32()
		r.b = r.take(n)
	} else {
		r.u8()
	}
	size := len(r.b)
	if len(r.b) > 0 && r.b[0] == streamReport {
		r.u8()
		r.vector()
	}
	if r.bad {
		return nil, 0
	}
	return r.b, size
}

func elicitsAck(kind byte, body []byte) bool {
	b, _ := streamContent(kind, body)
	return len(b) != 0
}

func streamTraffic(kind byte, body []byte) bool {
	b, n := streamContent(kind, body)
	if n > 200 {
		return true
	}
	r := cursor{b: b}
	r.varint()
	r.varint()
	return !r.bad && (len(r.b) != 1 || r.b[0] != streamPing)
}

func (s *session) fields(fields []byte, now time.Time) (fresh, repeated bool) {
	r := cursor{b: fields}
	for len(r.b) > 0 && !r.bad {
		tag := r.u8()
		v := r.vector8()
		switch tag {
		case fieldReport, fieldShortReport:
			s.readReport(tag, v, now)
		case fieldSeen:
			for ; len(v) >= seenEntrySize; v = v[seenEntrySize:] {
				if v[0] > lastDeclaration {
					continue
				}
				if d := s.declarations[v[0]]; d != nil && !d.retry.IsZero() && d.version == be.Uint16(v[1:]) {
					if d.tries == 1 && now.After(d.first) {
						s.controlRTT = now.Sub(d.first)
					}
					d.retry = time.Time{}
				}
			}
		}
		if tag < fieldFEC || tag > lastDeclaration || len(v) < declarationVersionSize {
			continue
		}
		if tag == fieldCredit && (s.wire.client || s.wire.caps&capCredit == 0 || (len(v)-declarationVersionSize)%creditEntrySize != 0) {
			continue
		}
		s.seen |= 1 << (tag - fieldFEC)
		version := be.Uint16(v)
		if previous, known := s.declared[tag]; known && int16(version-previous) <= 0 {
			repeated = true
			continue
		}
		fresh, s.declared[tag] = true, version
		v = v[declarationVersionSize:]
		switch tag {
		case fieldFEC:
			if s.group != nil {
				s.group.configure(v)
			}
		case fieldCarry:
			if s.server != nil && len(v) == 1 {
				if len(s.server.ports(addrPort(s.local).Port())) > 1 || v[0]&carryFew != 0 {
					s.limit = min(maxPaths, int(v[0]&carryPathMask))
				}
				s.announcePorts()
				s.reschedule()
			}
		case fieldPorts:
			if s.plan != nil {
				s.learnPorts(v)
			}
		case fieldPlace:
			s.movedFrom(v)
		case fieldCredit:
			var credits [maxPaths]uint16
			for ; len(v) != 0; v = v[creditEntrySize:] {
				if v[0] < maxPaths {
					credits[v[0]] = be.Uint16(v[1:])
				}
			}
			s.applyCredits(credits)
		case fieldReportInterval:
			if len(v) == 4 {
				s.reportInterval = time.Duration(be.Uint32(v)) * time.Microsecond
			}
		case fieldSizes:
			if len(v) == 3*2 {
				sizes := cursor{b: v}
				s.applySizes(sizes.u16(), sizes.u16(), sizes.u16())
			}
		}
	}
	return
}

func (s *session) pad(frame []byte) []byte {
	size := len(frame) + s.wire.overhead()
	if s.avoidLow == 0 || size < s.avoidLow || size > s.avoidHigh || s.avoidHigh >= s.wireSize() {
		return frame
	}
	return s.padTo(frame, s.avoidHigh+1)
}

func (s *session) padTo(frame []byte, size int) []byte {
	n := size - s.wire.overhead() - len(frame)
	if n <= 0 {
		return frame
	}
	if frame[0]&flagFields == 0 {
		return append(frame, make([]byte, n)...)
	}
	body, fields, ok := splitFrame(frame)
	if !ok {
		return frame
	}
	b := make([]byte, 1+len(body)+n, len(frame)+n)
	copy(b, frame[:1+len(body)])
	return be.AppendUint16(append(b, fields...), uint16(len(fields)))
}

// A repeated stream ACK may be the only copy to arrive. Repeat the path
// reports it carried too, even if no new packets arrived in the meantime.
func (s *session) reportPaths(path *udpPath, repeat bool) uint16 {
	if s.reportInterval == 0 {
		return 0
	}
	var mask uint16
	if repeat {
		mask = s.lastReports & s.openPaths()
	}
	for i, p := range s.paths {
		if p != nil && p.rx.bytes != p.rx.reportedBytes && (p == path || !p.lastData.Before(p.rx.lastReport)) {
			mask |= 1 << i
		}
	}
	return mask
}

func (s *session) reportSize(mask uint16) int {
	if mask == 0 {
		return 0
	}
	n := s.pathReportSize()
	for i, p := range s.paths {
		if mask&(1<<i) != 0 && (s.along != nil || p != nil && p.rx.probed) {
			n += reportBitmapSize
			break
		}
	}
	return bits.OnesCount16(mask)*n + fieldsLengthSize
}
