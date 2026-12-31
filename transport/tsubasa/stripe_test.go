package tsubasa

import (
	"bytes"
	"math"
	"testing"
	"time"
)

func (r *receiver) report(now time.Time, caps uint64, room int) []byte {
	return appendReport(nil, r.reportBody(now, caps, room))
}

func dataFrame(id, offset uint64, data []byte, fin bool) []byte {
	b := make([]byte, streamDataPrefixSize, len(data)+streamFrameOverhead)
	b[0] = streamData
	if fin {
		b[1] = streamFIN
	}
	b = appendInts(b, id, offset, uint64(len(data)))
	return append(b, data...)
}

func TestStripeRepair(t *testing.T) {
	for _, whole := range []bool{false, true} {
		s := newSession(&wire{caps: capShort}, Config{MTU: DefaultMTU}, nil, nil)
		now := s.epoch
		l := measuredLane(0, now, 40*time.Millisecond, 2e6)
		s.paths[0] = l.udpPath
		m := s.newMux(1)
		m.lanes[0], m.main = l, l
		if whole {
			l.tx.passed = DefaultMTU
			l.losses.rate, l.losses.samples = .01, 512
		}
		var g *outputStripe
		var rx receiver
		payload := bytes.Repeat([]byte{123}, 1200)
		for i := 0; i < 3; i++ {
			b := append(m.tx.header(nil), dataFrame(1, uint64(i*len(payload)), payload, false)...)
			b, g = m.member(l, b, memberFlags{}, now)
			if i == 1 {
				continue
			}
			p, ok := parseStreamPacket(b)
			if !ok || len(rx.accept(p, now)) != 1 {
				t.Fatal("invalid member", i)
			}
		}
		report, ok := parseStreamPacket(rx.report(now, capShort, 1400))
		if !ok || report.ack == nil {
			t.Fatal("missing tally")
		}
		m.acknowledge(report.ack, now)
		if !g.closed || g.missing() != 1 || g.whole != whole || m.repairFor(nil) != g {
			t.Fatal("wrong repair decision", whole)
		}
		for i := 1; i <= g.cost(); i++ {
			p, ok := parseStreamPacket(m.repairPacket(nil, g, l, false))
			if !ok || p.parity == nil || p.parity.whole != whole {
				t.Fatal("invalid repair", i)
			}
			got := rx.accept(p, now)
			if i < g.cost() && len(got) != 0 {
				t.Fatal("recovered before enough symbols arrived")
			}
			if i == g.cost() && (len(got) != 1 || !bytes.Equal(got[0].data, payload) || got[0].offset != 1200) {
				t.Fatal("failed to recover the missing member", whole)
			}
		}
		if rx.used != 0 {
			t.Fatal("recovered stripe retained its symbols")
		}
		if rx.whole != 3 || !rx.immediate {
			t.Fatal("missing prompt repeat after recovery")
		}
		complete, ok := parseStreamPacket(rx.report(now, capShort, 1400))
		if !ok || complete.ack == nil {
			t.Fatal("invalid completion report")
		}
		m.acknowledge(complete.ack, now)
		m.acknowledge(report.ack, now)
		if len(m.tx.pending) > 0 || m.tx.inFlight != 0 || m.tx.bytes != 0 {
			t.Fatal("stale report reopened a stripe")
		}
	}

	s := newSession(&wire{caps: capShort}, Config{MTU: DefaultMTU}, nil, nil)
	m := s.newMux(1)
	l := measuredLane(0, s.epoch, 40*time.Millisecond, 2e6)
	m.lanes[0], m.main = l, l
	g := &outputStripe{on: l, first: 1, last: maxStripeSize, whole: true, closed: true, poke: 3}
	m.tx.number = g.last
	g.longest = 1201
	for i := 0; i < maxStripeSize; i++ {
		g.sources = append(g.sources, bytes.Repeat([]byte{byte(i)}, g.longest))
	}

	// One stripe can finish a batch and start another while the other
	// still has unsent symbols in its first batch.
	a, b := *g, *g
	a.poke, b.poke = repairBatchSize, repairBatchSize
	b.parity = repairBatchStep
	for i := 0; i < repairBatchSize; i++ {
		for _, stripe := range []*outputStripe{&a, &b} {
			seed := repairSeed(0, stripe.parity)
			p, ok := parseStreamPacket(m.repairPacket(nil, stripe, l, false))
			if !ok || p.parity == nil || p.parity.seed != seed ||
				!bytes.Equal(p.parity.data, referenceEncodeRepair(stripe.sources, seed, false)) {
				t.Fatal("incorrect interleaved repair", i, seed)
			}
		}
	}

	// Two probe timeouts can change the symbol size between consecutive
	// repairs. Only packets actually sent consume a repair number.
	m.repairPacket(nil, g, l, false)
	if len(g.ready) == 0 || g.parity != 1 || g.poke != 2 || len(g.flying) != 1 {
		t.Fatal("incorrect accounting for prepared repairs")
	}
	m.tx.backoff = 2
	if !m.wantsRepair(g) || g.whole || g.ready != nil {
		t.Fatal("retained whole-packet repairs after switching to halves")
	}
	p, ok := parseStreamPacket(m.repairPacket(nil, g, l, false))
	seed := repairSeed(0, 1)
	if !ok || p.parity == nil || p.parity.whole || p.parity.seed != seed ||
		!bytes.Equal(p.parity.data, referenceEncodeRepair(halves(g.sources), seed, false)) {
		t.Fatal("invalid first repair after switching to halves")
	}
}

func TestRepairAtWindowLimit(t *testing.T) {
	now := time.Unix(10, 0)
	var rx receiver
	for n := uint64(2); n < maxStripes+2; n++ {
		rx.accept(streamPacket{base: 1, number: n, first: n, body: []byte{streamPing}}, now)
	}
	if rx.next != 1 || len(rx.stripes) != maxStripes {
		t.Fatal("expected a gap before a full stripe table")
	}
	if rx.used != 1 {
		t.Fatal("only the open stripe should still hold a packet", rx.used)
	}
	// The first stripe was lost in full. Its repair comes after every
	// number in the window, but only the original slot is needed.
	b := append([]byte{1, 0}, dataFrame(1, 0, []byte("hello"), false)...)
	b = append(b, streamMember, 0, 0)
	seed := repairSeed(0, 0)
	p := streamPacket{base: 1, number: 1 + receiveSpan, parity: &streamParity{
		first: 1, count: 1, whole: true,
		repair: repair{seed: seed, data: encodeRepair([][]byte{b}, seed, false)},
	}}
	got := rx.accept(p, now)
	if len(got) != 1 || string(got[0].data) != "hello" || rx.next != maxStripes+2 || len(rx.seen) != 0 {
		t.Fatal("repair failed to release the receive window")
	}
	if len(rx.accept(p, now)) != 0 {
		t.Fatal("duplicate repair delivered data twice")
	}
	// A late repair confirms the member count of a released stripe.
	p.parity.first = 2
	if len(rx.accept(p, now)) != 0 || !rx.stripes[1].complete() || rx.used != 1 {
		t.Fatal("late repair reopened a released stripe")
	}
}

func TestLaneRetirement(t *testing.T) {
	s := newSession(&wire{client: true, caps: capShort}, Config{MTU: DefaultMTU}, nil, nil)
	now := s.epoch
	s.paths[0] = measuredLane(0, now, 10*time.Millisecond, 5e6).udpPath
	s.paths[1] = measuredLane(1, now, 20*time.Millisecond, 3e6).udpPath
	m := s.newMux(1)
	c, err := m.open("example.org:443")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.Write(make([]byte, 1024)); err != nil {
		t.Fatal(err)
	}
	next := now.Add(time.Second)
	original := m.startTurn(now).nextFrame(now, &next)
	if original.path != s.paths[0] {
		t.Fatal("wrong initial path")
	}
	s.removePath(s.paths[0])
	retry := m.startTurn(now).nextFrame(now, &next)
	if retry.path != s.paths[1] || m.tx.backoff != 0 || len(retry.data) < 7 {
		t.Fatal("did not migrate before timeout")
	}
	p, ok := parseStreamPacket(retry.data[streamHeaderSize:])
	if !ok || p.parity == nil || p.parity.first != 1 {
		t.Fatal("expected a repair for the retired lane")
	}
}

func TestStreamTimers(t *testing.T) {
	s := newSession(&wire{}, Config{MTU: DefaultMTU}, nil, nil)
	now := s.epoch
	m := s.newMux(1)
	m.lanes[0] = measuredLane(0, now, 10*time.Millisecond, 2e6)
	m.lanes[1] = measuredLane(1, now, 90*time.Millisecond, 4e6)
	m.main = m.lanes[0]
	m.lanes[1].tx.sentBytes = 100
	if m.timeout() != 99*time.Millisecond {
		t.Fatal("PTO ignored slow lane", m.timeout())
	}
	m.tx.lastSend = now
	m.timers(now.Add(time.Second), now.Add(2*time.Second))
	if m.tx.probes != 0 {
		t.Fatal("spurious idle probes")
	}
	m.tx.windowHeld = true
	m.timers(now.Add(time.Second), now.Add(2*time.Second))
	if m.tx.probes != 2 || m.timeout() != 198*time.Millisecond {
		t.Fatal("unexpected probes or backoff")
	}
	for _, seq := range []uint64{2, 1} {
		b := appendInts([]byte{byte(3 - seq), byte(2 - seq), streamAckRate}, seq, seq, seq*1000)
		p, ok := parseStreamPacket(b)
		if !ok {
			t.Fatal("invalid ACK frequency frame")
		}
		m.handle(p, now)
	}
	if m.ackEvery != 2 || m.ackDelay != 2*time.Millisecond {
		t.Fatal("reordered ACK frequency replaced a newer value")
	}
}

func TestStreamKeepalive(t *testing.T) {
	s := newSession(&wire{client: true}, Config{MTU: DefaultMTU}, nil, nil)
	m := s.newMux(1)
	now, later := s.epoch, s.epoch.Add(time.Minute)
	m.tx.header(nil)
	m.tx.track(0, 1)
	m.sentPacket(now)
	m.newStream(1)
	m.timers(later, later)
	if m.tx.ping {
		t.Fatal("an outstanding packet already probes the peer")
	}
	m.tx.progress.next = 2
	m.tx.settle(1)
	due := m.timers(now, later)
	if wait := due.Sub(now); wait < 35*time.Second || wait > 50*time.Second {
		t.Fatal("unexpected keepalive interval", wait)
	}
	if m.timers(due.Add(-time.Millisecond), later) != due || m.tx.ping {
		t.Fatal("keepalive deadline moved")
	}
	m.wire.peerCaps = capBack
	m.timers(due, later)
	if m.tx.ping {
		t.Fatal("outer keepalives suffice for this peer")
	}
	m.wire.peerCaps = 0
	m.timers(due, later)
	if !m.tx.ping {
		t.Fatal("missing stream keepalive")
	}
	m.tx.ping = false
	m.forget(1, 0)
	m.timers(later, later)
	if m.tx.ping {
		t.Fatal("no open streams")
	}

	m.wire.peerCaps = capBack
	m.main = measuredLane(0, now, 40*time.Millisecond, 2e6)
	m.lanes[0] = m.main
	c := m.newStream(3)
	c.expectReply(true)
	if d := m.timers(now, later); d != now.Add(replyProbeRounds*m.timeout()) {
		t.Fatal("missing response probe", d)
	}
	c.expectReply(false)
	m.tx.lastReceived = now.Add(time.Second)
	m.tx.expectMore(initialSize, false)
	due = m.tx.lastReceived.Add(m.timeout())
	if m.timers(now, later) != due || m.tx.ping {
		t.Fatal("full response did not shorten the probe interval")
	}
	m.timers(due, later)
	if !m.tx.ping || m.tx.probeIn != 2 {
		t.Fatal("missing probe or backoff after a stalled response")
	}
	m.tx.ping = false
	m.tx.expectMore(initialSize, true)
	if m.timers(later, later) != later || m.tx.ping {
		t.Fatal("probed a completed response")
	}
}

func TestStripeLoss(t *testing.T) {
	var loss stripeLoss
	now := time.Unix(10, 0)
	loss.add(512, 0, now)
	loss.add(128, 32, now.Add(time.Second))
	if math.Abs(loss.rate-.25) > 1e-12 || loss.estimate(true, true) <= loss.rate {
		t.Fatal("did not track a change in loss", loss)
	}
	var odds repairOdds
	for _, cost := range []int{1, 2} {
		// One outstanding source, one repair. Two halves are needed
		// to make up for a lost source when coding in halves.
		want := .99
		if cost == 2 {
			want = .9
		}
		if got := odds.covered(.1, cost, 0, 1, 1); math.Abs(got-want) > 1e-12 {
			t.Fatal("coverage", cost, got)
		}
	}
}

func TestRepairOrder(t *testing.T) {
	s := newSession(&wire{caps: capShort}, Config{MTU: DefaultMTU}, nil, nil)
	m := s.newMux(1)
	l := measuredLane(0, s.epoch, 40*time.Millisecond, 2e6)
	m.lanes[0] = l
	var groups [4]*outputStripe
	for i := range groups {
		g := &outputStripe{first: uint64(i + 1), on: l, size: 800, sources: [][]byte{{1}}, closed: true}
		g.sooner, g.brief = i > 0, i == 2
		g.tail, g.flight = i == 0, 1
		groups[i] = g
	}
	for i := len(groups) - 1; i >= 0; i-- {
		m.tx.supply(groups[i], bulkChance)
		if i > 0 {
			groups[i].poke = 1
		}
	}
	for _, i := range []int{2, 1, 3} {
		if m.repairFor(nil) != groups[i] || m.tx.behindTail || groups[0].target == 0 {
			t.Fatal("unexpected repair priority", i)
		}
		groups[i].poke = 0
	}
	if m.repairFor(nil) != nil || !m.tx.behindTail || len(m.tx.repairQueue) != 0 {
		t.Fatal("completed tail did not yield its window")
	}
}

func TestLegacyDatagramStripe(t *testing.T) {
	s := newSession(&wire{caps: capDatagram}, Config{MTU: DefaultMTU}, nil, nil)
	m := s.newMux(1)
	l := &lane{udpPath: s.paths[0]}
	now := s.epoch
	m.tx.datagrams = []queuedDatagram{{id: 1, data: []byte("a"), at: now}}
	m.tx.backlog = 1
	b, g, _ := m.packetBody(nil, sendPlan{lane: l}, m.packetSize(), now)
	p, ok := parseStreamPacket(b)
	if !ok || p.first != 1 || g == nil || !g.optional || m.probeRepair(now) != nil {
		t.Fatal("pure datagram required retransmission")
	}
	m.tx.datagrams = []queuedDatagram{{id: 1, data: []byte("b"), at: now}}
	m.tx.backlog = 1
	m.sendReliable(appendInts([]byte{streamCredit}, 1, 1024))
	b, mixed, _ := m.packetBody(nil, sendPlan{lane: l}, m.packetSize(), now)
	p, ok = parseStreamPacket(b)
	if !ok || mixed != g || mixed.optional || len(p.frames) != 2 || p.frames[0].kind != streamCredit || p.frames[1].kind != streamDatagram {
		t.Fatal("expected a reliable mixed stripe with credit first")
	}
}
