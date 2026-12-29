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
	fieldFEC            = 0x10
	fieldSizes          = 0x11
	fieldCarry          = 0x12
	fieldPorts          = 0x13
	fieldPlace          = 0x16
	fieldReportInterval = 0x17
	lastDeclaration     = 0x19

	carryPathMask = 0x3f
	carryFew      = 0x40 // Limit paths even when alternate addresses share a port.
	reportWait    = 20 * time.Millisecond

	fieldHeaderSize        = 1 + 1 // tag, length
	fieldsLengthSize       = 2     // trailer after all fields
	declarationVersionSize = 2
	seenEntrySize          = 1 + declarationVersionSize
	pathReportBodySize     = 1 + 4*8 + 4 // path, four counters, ACK delay
	pathReportSize         = fieldHeaderSize + pathReportBodySize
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

type pathStats struct {
	counter, packets, bytes uint64
	highestAt, lastReport   time.Time
	reportedBytes           uint64
	probed                  bool
	recent                  [2]uint64
	loss                    inputLoss
	epoch                   time.Time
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

func (p *pathStats) appendReport(b []byte, path byte, now time.Time, limit int) []byte {
	start := len(b)
	b = append(b, fieldReport, pathReportBodySize, path)
	b = be.AppendUint64(b, p.counter)
	b = be.AppendUint64(b, p.packets)
	b = be.AppendUint64(b, p.bytes)
	b = be.AppendUint64(b, uint64(p.highestAt.Sub(p.epoch).Microseconds()))
	p.lastReport, p.reportedBytes = now, p.bytes
	b = be.AppendUint32(b, uint32(min(now.Sub(p.highestAt).Microseconds(), math.MaxUint32)))
	if p.probed && len(b)+reportBitmapSize <= limit {
		b[start+1] += reportBitmapSize
		b = be.AppendUint64(be.AppendUint64(b, p.recent[0]), p.recent[1])
		p.probed = false
	}
	return b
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
	for s.owed != 0 && len(b)+pathReportSize <= limit {
		id := path.id
		if s.owed&(1<<id) == 0 {
			id = byte(bits.TrailingZeros16(s.owed))
		}
		s.owed &^= 1 << id
		p := s.paths[id]
		if p == nil || p.rx.packets == 0 {
			continue
		}
		b = p.rx.appendReport(b, id, now, limit)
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
			if p != nil && p.listener == removed {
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
		case fieldReport:
			s.feedback(v, now)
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
	n := pathReportSize
	for i, p := range s.paths {
		if mask&(1<<i) != 0 && (s.along != nil || p != nil && p.rx.probed) {
			n += reportBitmapSize
			break
		}
	}
	return bits.OnesCount16(mask)*n + fieldsLengthSize
}
