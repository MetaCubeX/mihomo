package tsubasa

import (
	"bytes"
	"encoding/binary"
	"time"
)

const (
	frameData           = 0x01
	frameFragment       = 0x02
	frameFECData        = 0x07
	frameFECRepair      = 0x08
	frameShortData      = 0x14
	frameShortFECData   = 0x15
	frameShortFECRepair = 0x16

	dataHeaderSize      = 1 + 2 + 4             // type, length, sequence
	shortDataHeaderSize = 1 + 3                 // type, sequence
	fragmentHeaderSize  = 1 + 2 + 4 + 2 + 2 + 2 // type, message, sequence, offset, total, length
	datagramMarker      = 0x01                  // inside DATA, before the token and stream ID

	maxQueuedDatagrams     = 64
	maxDatagramAge         = 50 * time.Millisecond
	queuedDatagramOverhead = 64
	maxEarlyDatagrams      = 64
	maxFragments           = 256
	fragmentLifetime       = 3 * time.Second
	maxGroups              = 128
	maxDatagramMemory      = 4 << 20
)

type fragmentSet struct {
	data     []byte
	parts    map[int]int
	received int
	created  time.Time
}

type generation struct {
	sources               [][]byte
	parity                []repair
	count, received       int
	created, last, solved time.Time
	counted               bool
	arrived               int
	seen                  [(maxFECGroup + 63) / 64]uint64
}

func (g *generation) complete() bool {
	return g.count > 0 && g.received >= g.count
}

func (g *generation) source(index int) {
	bit := uint64(1) << (index % 64)
	if g.seen[index/64]&bit == 0 {
		g.seen[index/64] |= bit
		g.arrived++
	}
}

type datagrams struct {
	along              *slidingFEC
	group              *groupFEC
	order              datagramOrder
	earlyToken         uint32
	early              [][]byte
	sendSeq            uint32
	recvSeq, recvGroup uint64
	fragments          map[uint64]*fragmentSet
	groups             map[uint32]*generation
	memory             int
}

type queuedDatagram struct {
	id   uint64
	data []byte
	at   time.Time
}

func (d *queuedDatagram) size() int {
	return 1 + varintSize(d.id) + varintSize(uint64(len(d.data))) + len(d.data)
}

func (t *sender) popDatagram() {
	t.backlog -= len(t.datagrams[0].data)
	t.datagrams[0] = queuedDatagram{}
	t.datagrams = t.datagrams[1:]
}

func (t *sender) trimDatagrams(now time.Time, size int) {
	for len(t.datagrams) > 0 {
		d := t.datagrams[0]
		if now.Sub(d.at) <= maxDatagramAge && len(d.data)+queuedDatagramOverhead <= size {
			break
		}
		t.crowded = now
		t.popDatagram()
	}
}

func (t *sender) packDatagrams(b []byte, room int, now time.Time) []byte {
	for len(t.datagrams) > 0 {
		d := t.datagrams[0]
		if len(b)+d.size() > room {
			break
		}
		b = appendInts(append(b, streamDatagram), d.id, uint64(len(d.data)))
		b = append(b, d.data...)
		if now.Sub(d.at) > briefSpan {
			t.crowded = now
		}
		t.popDatagram()
	}
	return b
}

// Leave room for both the source header and its largest repair.
func (s *session) datagramBudget() (overhead, top int) {
	overhead, top = s.wire.overhead(), s.wireSize()
	var sourceSize, repairSize int
	switch {
	case s.along != nil:
		sourceSize, repairSize = sourceHeaderSize, repairHeaderSize
	case s.group == nil:
		return
	case s.wire.caps&capShort != 0:
		sourceSize, repairSize = shortFECDataHeaderSize, shortFECRepairHeaderSize
	default:
		sourceSize, repairSize = fecDataHeaderSize, fecRepairHeaderSize
	}
	return overhead + sourceSize, top - (repairSize + symbolLengthSize - sourceSize)
}

// Try the short DATA header first. It has no length field, so a packet
// that needs padding must be planned again with the long header.
func (s *session) datagramSize(n int) (header, chunk int) {
	overhead, top := s.datagramBudget()
	header = dataHeaderSize
	if s.wire.caps&capShort != 0 || s.along != nil {
		header = shortDataHeaderSize
	}
	for overhead+header+n <= top {
		if !s.inWindow(overhead + header + n) {
			return header, n
		}
		if s.config.Policy == "split" {
			break
		}
		if s.avoidHigh >= top {
			if s.config.Policy == "padup" {
				return 0, 0
			}
			break
		}
		if header == dataHeaderSize {
			return header, n
		}
		header = dataHeaderSize
	}
	if s.avoidHigh >= top {
		top = s.avoidLow - 1
	}
	return fragmentHeaderSize, top - overhead - fragmentHeaderSize
}

func (s *session) inWindow(size int) bool {
	return s.avoidHigh > 0 && size >= s.avoidLow && size <= s.avoidHigh
}

func (c *Conn) sendDatagram(b []byte) (bool, error) {
	if len(b) > maxDatagram {
		return false, ErrDatagramTooLarge
	}
	if c.config.CC || c.wire.caps&capDatagramPacket == 0 {
		// Older peers carry DATAGRAM frames inside numbered stream packets.
		// Bound queueing delay even when the stream window is full.
		if len(b)+queuedDatagramOverhead > c.packetSize() {
			return false, ErrDatagramTooLarge
		}
		if len(c.tx.datagrams) >= maxQueuedDatagrams {
			c.tx.popDatagram()
		}
		c.tx.datagrams = append(c.tx.datagrams, queuedDatagram{id: c.id, data: bytes.Clone(b), at: time.Now()})
		c.tx.backlog += len(b)
		c.reschedule()
		return true, nil
	}
	// QUIC performs path MTU discovery through loss. Never turn one of
	// its probes into a fragmented success (wire v2, §5.13).
	if len(b) > quicMinInitialSize && b[0]&quicFixedBit != 0 {
		if header, _ := c.datagramSize(len(b) + ipv4UDPOverhead); header == fragmentHeaderSize || header == 0 {
			return true, nil
		}
	}
	var prefix [1 + 4 + binary.MaxVarintLen64]byte // marker, token, stream ID
	prefix[0] = datagramMarker
	header := appendInts(be.AppendUint32(prefix[:1], c.token), c.id)
	total := len(header) + len(b)
	frameHeader, chunk := c.datagramSize(total)
	if chunk <= 0 {
		return false, ErrDatagramTooLarge
	}
	required := (total + chunk - 1) / chunk
	if required > maxFragments {
		return false, ErrDatagramTooLarge
	}
	// Drain older fragments first. Never number another datagram while
	// all usable paths are full, even if the session queue has room.
	if len(c.out) != 0 {
		c.dispatch(c.session)
	}
	if c.datagramPaths() == 0 {
		return false, nil
	}
	if c.group != nil {
		k := c.group.size
		groups := (min(len(c.group.packets), k-1) + required + k - 1) / k
		required += groups * max(minBurstRepairs, c.group.redundancy)
	} else if c.along == nil {
		// At least the first fragment goes straight to a path writer.
		required--
	}
	// A large legacy FEC group can emit more repairs than the default
	// queue holds. Admit the entire datagram before numbering it.
	if len(c.out) == 0 && required > cap(c.out) {
		c.out = make(chan outboundFrame, required)
	}
	if required > cap(c.out)-len(c.out) {
		return false, nil
	}
	c.sendDatagramFrames(header, b, frameHeader, chunk)
	return true, nil
}

func (s *session) sendDatagramFrames(header, b []byte, frameHeader, chunk int) {
	seq := s.sendSeq
	s.sendSeq++
	total := len(header) + len(b)
	protected := s.along != nil || s.group != nil
	var frames [][]byte
	for off := 0; off < total; off += chunk {
		n := min(chunk, total-off)
		var path *udpPath
		if !protected {
			path = s.pickPath()
		}
		var p []byte
		var buf *packetBuffer
		if path != nil {
			buf = s.buffers.get(frameHeader + n)
			p = buf.data
		} else {
			size := frameHeader + n
			if s.along != nil {
				size = sourceCapacity(size)
			}
			p = make([]byte, 0, size)
		}
		switch frameHeader {
		case shortDataHeaderSize:
			p = append24(append(p, frameShortData), seq)
		case dataHeaderSize:
			p = be.AppendUint16(append(p, frameData), uint16(total))
			p = be.AppendUint32(p, seq)
		case fragmentHeaderSize:
			p = be.AppendUint16(append(p, frameFragment), uint16(seq))
			p = be.AppendUint32(p, seq)
			p = be.AppendUint16(p, uint16(off))
			p = be.AppendUint16(p, uint16(total))
			p = be.AppendUint16(p, uint16(n))
		}
		// Read the stream header and payload as one message without first
		// copying them into a second, contiguous datagram.
		k := min(len(header), n)
		p = append(append(p, header[:k]...), b[:n-k]...)
		header, b = header[k:], b[n-k:]

		// Padding is part of the symbol covered by parity.
		if frameHeader != shortDataHeaderSize && s.avoidHigh != 0 {
			overhead, top := s.datagramBudget()
			if s.avoidHigh < top && s.inWindow(overhead+len(p)) {
				p = extendSymbol(p, s.avoidHigh+1-overhead)
			}
		}
		switch {
		case protected:
			frames = append(frames, p)
		case path != nil:
			s.queueFrame(path, outboundFrame{data: p, buffer: buf, cost: len(p) + s.wire.sealedOverhead()})
		default:
			// The remaining fragments already have space reserved.
			s.emit(p)
		}
	}
	if s.along != nil {
		s.sendProtected(frames, time.Now())
	} else if s.group != nil {
		s.group.send(s, frames, total, time.Now())
	}
}

func (d *datagrams) expire(now time.Time) {
	for id, part := range d.fragments {
		if now.Sub(part.created) > fragmentLifetime {
			d.memory -= len(part.data)
			delete(d.fragments, id)
		}
	}
}

func (d *datagrams) release(g *generation) {
	for _, p := range g.sources {
		d.memory -= len(p)
	}
	for _, v := range g.parity {
		d.memory -= len(v.data)
	}
	g.sources, g.parity = nil, nil
}

func (s *session) receiveFEC(kind byte, b []byte, now time.Time) {
	d := &s.datagrams
	r := cursor{b: b}
	short := kind == frameShortFECData || kind == frameShortFECRepair
	source := kind == frameShortFECData || kind == frameFECData
	var gen uint64
	var index int
	if short {
		gen = nearest(uint64(r.u16()), d.recvGroup, 16)
		index = int(r.u8())
	} else {
		gen = uint64(r.u32())
		index = r.u16()
	}
	if r.bad || len(r.b) == 0 || index > maxFECGroup || source && index == maxFECGroup {
		return
	}
	if d.group == nil {
		if source {
			s.receiveData(r.b[0]&frameTypeMask, r.b[1:], now)
		}
		return
	}
	if d.memory+len(b) > maxDatagramMemory {
		return
	}
	f := d.group
	f.feedback.symbols++
	f.late.advance()
	s.reschedule()
	id := uint32(gen)
	g := d.groups[id]
	if g == nil {
		if f.retired[id] {
			if source {
				s.receiveData(r.b[0]&frameTypeMask, r.b[1:], now)
			}
			return
		}
		if d.groups == nil {
			d.groups = make(map[uint32]*generation)
		}
		g = &generation{created: now, last: now}
		d.groups[id] = g
		f.order = append(f.order, id)
		d.retireGroups(now)
	} else if g.complete() {
		if source && index < g.count {
			g.source(index)
		}
		return
	}
	if gen > d.recvGroup {
		d.recvGroup = gen
		f.by(now.Add(f.late.wait()))
	}
	if after := d.groups[id+2]; after != nil && (source || f.requests[id].copies == 0) {
		f.late.recent = max(f.late.recent, now.Sub(after.created))
	}
	if source {
		if index >= maxFECGroup || g.count != 0 && index >= g.count {
			return
		}
		for len(g.sources) <= index {
			g.sources = append(g.sources, nil)
		}
		if g.sources[index] != nil {
			return
		}
		// The packet reader takes ownership of the original plaintext.
		g.source(index)
		g.sources[index] = bytes.Clone(r.b)
		g.received++
		d.memory += len(r.b)
		s.receiveData(r.b[0]&frameTypeMask, r.b[1:], now)
	} else {
		var v repair
		if short {
			index++
			v.seed = repairSeed(id, int(r.u8()))
			v.data = r.b
		} else {
			width := r.u16()
			v.seed = r.u32()
			v.data = r.take(width)
		}
		if r.bad || index < 1 || index > maxFECGroup || index < len(g.sources) || g.count != 0 && g.count != index ||
			len(v.data) < symbolLengthSize || len(g.parity) >= index+8 || len(g.parity) > 0 && len(g.parity[0].data) != len(v.data) {
			return
		}
		for _, p := range g.parity {
			if p.seed == v.seed {
				return
			}
		}
		if g.count == 0 {
			f.feedback.observe(index)
		}
		g.count = index
		g.parity = append(g.parity, v)
		d.memory += len(v.data)
	}
	g.last = now
	f.by(now.Add(harqSettle))
	if g.count == 0 || len(g.parity)+g.received < g.count {
		return
	}
	if g.received < g.count {
		sources := make([][]byte, g.count)
		copy(sources, g.sources)
		if !recoverSymbols(sources, g.parity, true) {
			return
		}
		for i, p := range sources {
			if len(p) > 0 && (i >= len(g.sources) || g.sources[i] == nil) {
				s.receiveData(p[0]&frameTypeMask, p[1:], now)
			}
		}
		f.feedback.rebuilt += uint64(g.count - g.received)
		g.received = g.count
		g.solved = now
		f.pending = append(f.pending, g)
	} else {
		f.feedback.finish(g)
	}
	d.release(g)
}

func (s *session) receiveData(kind byte, b []byte, now time.Time) {
	d := &s.datagrams
	r := cursor{b: b}
	var data []byte
	var seq uint64
	switch kind {
	case frameData:
		size := r.u16()
		seq = nearest(uint64(r.u32()), d.recvSeq, 32)
		data = r.take(size)
	case frameShortData:
		seq = nearest(uint64(r.u24()), d.recvSeq, 24)
		data = r.b
	case frameFragment:
		msg := r.u16()
		seq = nearest(uint64(r.u32()), d.recvSeq, 32)
		key := seq<<16 | uint64(msg)
		off, total := r.u16(), r.u16()
		part := r.vector16()
		if r.bad || len(part) == 0 || off+len(part) > total {
			return
		}
		set := d.fragments[key]
		if set == nil {
			if len(d.fragments) >= maxGroups || d.memory+total > maxDatagramMemory {
				return
			}
			if d.fragments == nil {
				d.fragments = make(map[uint64]*fragmentSet)
			}
			set = &fragmentSet{data: make([]byte, total), parts: make(map[int]int), created: now}
			d.fragments[key] = set
			d.memory += total
		}
		if len(set.data) != total || len(set.parts) >= maxFragments {
			return
		}
		for start, end := range set.parts {
			if off < end && off+len(part) > start {
				return
			}
		}
		set.parts[off] = off + len(part)
		set.received += copy(set.data[off:], part)
		if set.received != total {
			return
		}
		data = set.data
		d.memory -= total
		delete(d.fragments, key)
	default:
		return
	}
	if r.bad {
		return
	}
	if seq > d.recvSeq {
		d.recvSeq = seq
	}
	// On the client parallel paths always require resequencing.
	if s.config.DisableReorder && (!s.wire.client || s.config.Paths <= 1) {
		s.deliverDatagram(data)
		return
	}
	due := d.order.due
	d.order.push(uint32(seq), data, now, s.deliverDatagram)
	d.order.release(now, s.deliverDatagram)
	if !d.order.due.IsZero() && (due.IsZero() || d.order.due.Before(due)) {
		s.reschedule()
	}
}

func (s *session) deliverDatagram(data []byte) {
	// TUN packets share the DATA sequence with stream datagrams, so
	// discard them only after reordering.
	v := cursor{b: data}
	if v.u8() != datagramMarker {
		return
	}
	token := v.u32()
	id := v.varint()
	if v.bad || id == 0 {
		return
	}
	m := s.muxes[token]
	if m == nil && !s.wire.client && token != s.lastToken {
		// A datagram can beat the reconnecting stream's first full token.
		// Deliver to the existing mux without claiming its return path.
		if s.server != nil {
			if old := s.server.streamOwner(s.identity, token); old != nil && old != s {
				if old.mu.TryLock() {
					if previous := old.muxes[token]; previous != nil && s.linkSerial > old.linkSerial {
						previous.datagram(id, v.b)
					}
					old.mu.Unlock()
				}
				return
			}
		}
		// Do not create a mux or claim its token from a DATAGRAM. Keep
		// the first arrivals for the latest token until a STREAM opens it.
		if s.earlyToken != token {
			s.earlyToken, s.early = token, nil
		}
		if len(s.early) < maxEarlyDatagrams {
			s.early = append(s.early, data)
		}
		return
	}
	if m != nil {
		m.datagram(id, v.b)
	}
}
