package tsubasa

import (
	"bytes"
	"net"
	"testing"
	"time"
)

func TestDatagramOrder(t *testing.T) {
	var q datagramOrder
	var got []byte
	deliver := func(p []byte) { got = append(got, p...) }
	now := time.Unix(10, 0)
	q.push(2, []byte{2}, now, deliver)
	q.push(1, []byte{1}, now.Add(time.Millisecond), deliver)
	q.release(now.Add(39*time.Millisecond), deliver)
	if len(got) > 0 || q.due.Sub(now) != 40*time.Millisecond {
		t.Fatal("gap released early")
	}
	q.release(q.due, deliver)
	q.push(0, []byte{0}, now.Add(time.Second), deliver)
	q.push(0, []byte{0}, now.Add(time.Second), deliver)
	q.push(4, []byte{4}, now.Add(time.Second), deliver)
	q.release(q.due, deliver)
	q.push(3, []byte{3}, now.Add(3*time.Second), deliver)
	if !q.due.IsZero() || !bytes.Equal(got, []byte{1, 2, 0, 4}) {
		t.Fatal("unexpected late or duplicate datagram", got)
	}

	// A TUN packet can fill the gap before a stream datagram.
	s := newSession(&wire{client: true, caps: capabilities}, Config{MTU: DefaultMTU}, nil, nil)
	c, err := s.newMux(1).open("udp:example.org:53")
	if err != nil {
		t.Fatal(err)
	}
	udp := appendInts(be.AppendUint32([]byte{datagramMarker}, c.token), c.id)
	udp = append(udp, 'x')
	ip := make([]byte, ipv4HeaderSize)
	ip[0] = 4<<4 | ipv4HeaderSize/4 // version and header length in words
	be.PutUint16(ip[2:], uint16(len(ip)))
	s.receiveData(frameShortData, append(append24(nil, 1), udp...), now)
	s.receiveData(frameShortData, append(append24(nil, 0), ip...), now)
	if len(c.packets) != 1 || string(c.popDatagram()) != "x" || !s.order.due.IsZero() {
		t.Fatal("stream datagram still waiting after the TUN packet arrived")
	}
}

func TestDatagramQueue(t *testing.T) {
	s := newSession(&wire{client: true, caps: capabilities}, Config{MTU: DefaultMTU}, nil, nil)
	m := s.newMux(1)
	pc := &PacketConn{mux: m}
	a, b := m.newStream(1), m.newStream(3)
	a.pc, a.destination = pc, &net.UDPAddr{Port: 53}
	b.pc, b.destination = pc, &net.UDPAddr{Port: 54}
	a.enqueueDatagram(make([]byte, 60000))
	b.enqueueDatagram([]byte("first"))
	a.enqueueDatagram(make([]byte, 60000))
	a.enqueueDatagram(make([]byte, 60000))
	if len(a.packets) != 2 || pc.queue.Len() != 3 {
		t.Fatal("wrong unread budget")
	}
	p, _, from, err := pc.WaitReadFrom()
	if err != nil || from != b.destination || string(p) != "first" {
		t.Fatal("a busy flow evicted another flow's datagram", err)
	}
	for i := 0; i < 300; i++ {
		a.enqueueDatagram([]byte{1})
	}
	if pc.queue.Len() != 302 {
		t.Fatal("short packets exhausted the receive queue")
	}
	pc.Close()
	if m.queuedBytes != 0 || len(a.packets) != 0 {
		t.Fatal("held packets after close")
	}

	// Hold the writer still. A full path must apply backpressure before
	// assigning a sequence number, without spilling into the session queue.
	c := m.newStream(5)
	c.udp = true
	first := s.paths[0]
	first.writes.queue = make(chan outboundFrame, pathQueueSize)
	for i := 0; i < pathQueueSize; i++ {
		if ok, err := c.sendDatagram([]byte{byte(i)}); !ok || err != nil {
			t.Fatal(i, err)
		}
	}
	if ok, err := c.sendDatagram(nil); ok || err != nil || len(s.out) != 0 || s.sendSeq != pathQueueSize {
		t.Fatal("queued past a full writer", ok, err, s.sendSeq)
	}
	second := newPath(1, nil, DefaultMTU, s.epoch)
	second.writes.queue = make(chan outboundFrame, pathQueueSize)
	s.installPath(second, s.epoch)
	s.activePaths |= 1 << second.id
	if ok, err := c.sendDatagram(nil); !ok || err != nil || second.writes.pending != 1 {
		t.Fatal("full writer blocked another path", ok, err)
	}

	// Hold the first write until the whole batch has left the queue.
	keys := testCredentials()
	s.wire.keys = trafficKeys(keys.psk, nil, true, true)
	rx := &wire{caps: capabilities, keys: trafficKeys(keys.psk, nil, true, false)}
	peer := newMemoryPacketConn(2)
	peer.packets = make(chan message)
	first.conn, first.remote = newMemoryPacketConn(1), peer
	deadline := time.Now().Add(time.Second)
	first.conn.SetWriteDeadline(deadline)
	peer.SetReadDeadline(deadline)
	ready := s.writable.wait()
	s.writers.Add(1)
	go s.writePath(first, first.writes.queue)
	defer func() {
		peer.Close()
		s.mu.Lock()
		first.stopWriter()
		s.mu.Unlock()
		s.writers.Wait()
	}()
	if err := waitFor(ready, deadline); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	if first.writes.pending != 0 || first.writes.bytes != 0 || len(first.writes.queue) != 0 {
		t.Error("writer only took part of the queue")
	}
	s.mu.Unlock()
	var buf [DefaultMTU]byte
	for i := 0; i < pathQueueSize; i++ {
		n, _, err := peer.ReadFrom(buf[:])
		if err != nil {
			t.Fatal(i, err)
		}
		plain, _, seq, _ := rx.open(buf[:n])
		if len(plain) == 0 || seq != uint64(i) || plain[len(plain)-1] != byte(i) {
			t.Fatal("missing or out-of-order datagram", i)
		}
	}
}

func TestDatagramRepair(t *testing.T) {
	now := time.Unix(100, 0)
	var enc datagramEncoder
	var dec datagramDecoder
	// Cross both the 24-bit source and 16-bit repair number boundaries.
	enc.next = 1<<24 - 2
	dec.next = enc.next
	// The newest source is short. An older packet sets the repair width
	// and a late original exercises the same vector multiply as the sender.
	// The second source has nonzero bytes beyond its original length.
	src := [][]byte{
		[]byte("one"), bytes.Repeat([]byte{2}, 704)[:700],
		bytes.Repeat([]byte{3}, 1400), []byte("four"),
		// These three payloads share a padded size but only two lengths.
		bytes.Repeat([]byte{5}, 1400), bytes.Repeat([]byte{6}, 1399), bytes.Repeat([]byte{7}, 1399),
		[]byte("last"),
	}
	for _, b := range src {
		enc.push(b, now)
	}
	for i := 4; i < len(src); i++ {
		n := uint32(enc.first+uint64(i)) & 0xffffff
		dec.source(n, src[i], now)
	}
	var found [][]byte
	product, _ := referenceTables()
	for i := 0; i < 2; i++ {
		frame := enc.encode(enc.next-1, len(src), .5, 32)
		want := make([]byte, symbolLengthSize+len(src[2]))
		seed := repairSeed(uint32(be.Uint16(frame[1:])), int(be.Uint16(frame[3:])))
		for back, scale := range referenceCoefficients(seed, len(src), false) {
			referenceAddSymbol(want, src[len(src)-1-back], &product[scale])
		}
		if !bytes.Equal(frame[repairHeaderSize:], want) {
			t.Fatal("datagram repair includes extra padding")
		}
		found = append(found, dec.repair(be.Uint16(frame[1:]), be.Uint16(frame[3:]), frame[repairHeaderSize:], now)...)
	}
	for _, i := range []int{2, 0} {
		n := uint32(enc.first+uint64(i)) & 0xffffff
		first, more := dec.source(n, src[i], now.Add(time.Millisecond))
		if !first {
			t.Fatal("missing original", i)
		}
		found = append(found, more...)
	}
	if len(found) != 2 || !bytes.Equal(found[0], src[1]) || !bytes.Equal(found[1], src[3]) || len(dec.gaps) != 0 {
		t.Fatal("incorrect recovery after reordered originals", found)
	}
	if first, _ := dec.source(1, src[3], now); first {
		t.Fatal("delivered the recovered datagram twice")
	}

	// Sample one of each pair of older packets. The only gap is the
	// unselected packet in the first pair. A dense repair can fill it.
	const count = 2 * recentSources
	last := enc.next + count - 1
	code := sourcePattern(count, count, 1, recentSources/2)
	var row [count]byte
	selected := chooseSources(uint16(last), code, row[:])
	skip := int(selected.back(recentSources)) ^ 1
	for back := count - 1; back >= 0; back-- {
		if back == skip {
			enc.push(src[2], now)
			continue
		}
		n := enc.push(src[0], now)
		dec.source(uint32(n)&0xffffff, src[0], now)
	}
	frame := enc.encode(last, count, 1, recentSources/2)
	got := dec.repair(uint16(last), be.Uint16(frame[3:]), frame[repairHeaderSize:], now)
	if len(frame) != repairHeaderSize+symbolLengthSize+len(src[0]) || len(got) != 0 || len(dec.rows) != 0 || len(dec.gaps) != 1 {
		t.Fatal("unselected source affected a sparse repair")
	}
	frame = enc.encode(last, count, 0, 0)
	got = dec.repair(uint16(last), be.Uint16(frame[3:]), frame[repairHeaderSize:], now)
	if len(got) != 1 || !bytes.Equal(got[0], src[2]) || len(dec.gaps) != 0 {
		t.Fatal("dense repair did not fill the remaining gap")
	}

	// The second pair introduces a new column into the first equation.
	// Expire an older gap, then use a late original to solve both pairs.
	expired := enc.push(src[3], now)
	enc.push(src[0], now)
	for _, b := range src[1:3] {
		last = enc.push(b, now)
		frame = enc.encode(last, 2, 0, 0)
		got = dec.repair(uint16(last), be.Uint16(frame[3:]), frame[repairHeaderSize:], now)
		if len(got) != 0 {
			t.Fatal("solved an incomplete pair")
		}
	}
	dec.discard(expired + 1)
	first, got := dec.source(uint32(last)&0xffffff, src[2], now)
	if !first || len(got) != 2 || !bytes.Equal(got[0], src[0]) || !bytes.Equal(got[1], src[1]) || len(dec.gaps) != 0 {
		t.Fatal("incorrect recovery after the gap list changed")
	}

	// Turn the window over. Neither the padding nor the unused part
	// of a larger slot may contribute to the next repair.
	full := bytes.Repeat([]byte{1}, 2*fecBlockSize)
	now = now.Add(sourceLifetime)
	for range dec.slots {
		n := enc.push(full, now)
		dec.source(uint32(n)&0xffffff, full, now)
	}
	now = now.Add(sourceLifetime)
	for _, size := range []int{len(full) - 1, fecBlockSize - 1} {
		short := full[:size:size]
		enc.push(full, now)
		last = enc.push(short, now)
		dec.source(uint32(last)&0xffffff, short, now)
		frame = enc.encode(last, 2, 0, 0)
		got = dec.repair(uint16(last), be.Uint16(frame[3:]), frame[repairHeaderSize:], now)
		if len(got) != 1 || !bytes.Equal(got[0], full) {
			t.Fatal("reused source slot changed the repair", size)
		}
	}

	// Keep larger slots while full packets are still arriving, then
	// shrink them after the window turns over with only small packets.
	now = now.Add(sourceLifetime)
	for range dec.slots {
		dec.source(uint32(dec.next)&0xffffff, full, now)
	}
	small := full[:fecBlockSize-1]
	for _, mixed := range []bool{true, true, false, false} {
		now = now.Add(sourceLifetime)
		for i := range dec.slots {
			b := small
			if mixed && i%2 == 0 {
				b = full
			}
			n := dec.next
			dec.source(uint32(n)&0xffffff, b, now)
			if mixed && cap(dec.get(n).body) != len(full) {
				t.Fatal("discarded a slot still needed by full packets")
			}
		}
	}
	for _, x := range dec.slots {
		if cap(x.body) != sourceCapacity(len(small)) {
			t.Fatal("retained a large slot after a run of small packets")
		}
	}
	slot := dec.get(dec.next - 1)
	dec.keep(slot, make([]byte, 2*DefaultMTU))
	dec.keep(slot, full)
	if cap(slot.body) != len(full) {
		t.Fatal("retained a jumbo slot")
	}
}

func TestDatagramNack(t *testing.T) {
	cfg := Config{MTU: DefaultMTU, FEC: true}
	s := newSession(&wire{caps: cfg.capabilities()}, cfg, nil, nil)
	now := s.epoch
	enc, dec := &s.along.encoder, &s.along.decoder
	enc.push([]byte("a"), now)
	enc.push([]byte("b"), now)
	dec.next = 1 << 24
	dec.source(1, []byte("b"), now)
	dec.heard = now
	due := dec.requestMore(s, now, now.Add(time.Second))
	if due.Sub(now) != nackInterval || len(s.out) != 0 {
		t.Fatal("did not wait for reordering")
	}
	dec.requestMore(s, due, now.Add(time.Second))
	if len(s.out) != 1 {
		t.Fatal("no request for the gap")
	}
	req := (<-s.out).data
	if req[0] != frameNack || req[1] != 1 {
		t.Fatal(req)
	}
	enc.answer(s, req[1:], due)
	if len(s.out) != 0 {
		t.Fatal("spent more than the repair budget")
	}
	enc.tokens = maxRepairTokens
	enc.answer(s, req[1:], due)
	n := len(s.out)
	enc.answer(s, req[1:], due)
	if n == 0 || len(s.out) != n || enc.tokens != float64(maxRepairTokens-n) {
		t.Fatal("duplicate request or incorrect charge")
	}
	if len(enc.repairs) != 0 {
		t.Fatal("a repair of an older source counted towards tail protection")
	}
	for len(s.out) > 0 {
		frame := (<-s.out).data
		found := dec.repair(be.Uint16(frame[1:]), be.Uint16(frame[3:]), frame[repairHeaderSize:], due)
		if n == len(s.out)+1 && (len(found) != 1 || string(found[0]) != "a") {
			t.Fatal("failed to recover the gap")
		}
	}
	dec.requestMore(s, now.Add(sourceLifetime), now.Add(time.Second))
	if len(dec.gaps) != 0 || len(dec.slots) != 0 || len(s.out) != 0 {
		t.Fatal("held a closed window")
	}
	last := enc.push(make([]byte, mtuFallback), now)
	s.pathMTU = mtuFloor
	if enc.emitRepair(s, last, 1, 1, 1, now) || enc.first != enc.next || len(s.out) != 0 {
		t.Fatal("retained an undeliverable repair after MTU reduction")
	}
	last = enc.push([]byte("next"), now)
	if !enc.emitRepair(s, last, 1, 1, 1, now) || len(enc.repairs) != 1 {
		t.Fatal("did not protect the new tail")
	}
}

func TestDatagramGroup(t *testing.T) {
	cfg := Config{MTU: DefaultMTU, FEC: true}
	cfg.fecDefaults()
	s := newSession(&wire{caps: capabilities}, cfg, nil, nil)
	g := s.group
	now := s.epoch
	g.send(s, [][]byte{{frameShortData, 0, 0, 0}}, 16, now)
	if len(s.out) != 4 || len(g.delayed) != 1 || len(g.packets) != 0 {
		t.Fatal("unexpected sparse generation")
	}
	at := g.flush(s, now, now.Add(time.Second))
	if at.Sub(now) != groupWait {
		t.Fatal("unexpected repair delay", at.Sub(now))
	}
	g.flush(s, at, now.Add(time.Second))
	if len(s.out) != 5 || len(g.delayed) != 0 {
		t.Fatal("missing delayed repair")
	}
	g.configure([]byte{0, 2, 0, 0, fecRest})
	if g.limit(1, at) != 0 {
		t.Fatal("resting path still used repairs")
	}
	g.rate = groupSize
	if g.limit(1, at) != 128 {
		t.Fatal("busy path did not widen its generations")
	}
	g.configure([]byte{0, 1, 0, 0, fecKeep})
	if g.redundancy != 2 || g.limit(1, at) != groupSize {
		t.Fatal("unexpected feedback change")
	}
}
