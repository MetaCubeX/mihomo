package tsubasa

import (
	"net/netip"
	"testing"
	"time"
)

func TestDeliveryRate(t *testing.T) {
	s := newSession(&wire{keys: &keyPair{}}, Config{MTU: 1200}, nil, nil)
	q := &s.paths[0].tx
	var rx pathStats
	rx.epoch = s.epoch
	send := func(n uint64, at time.Duration) {
		now := s.epoch.Add(at)
		q.offer(0)
		q.sent(n, 1200, at, now, true, false)
		rx.add(n, 1200, now.Add(10*time.Millisecond))
	}
	report := func(at time.Duration) []byte {
		now := s.epoch.Add(at)
		ack := rx.appendReport(nil, 0, now.Add(-10*time.Millisecond), DefaultMTU)[fieldHeaderSize:]
		s.feedback(ack, now)
		return ack
	}
	send(0, 0)
	report(20 * time.Millisecond)
	// The idle second before the burst is not part of its delivery interval.
	for i := 1; i <= 11; i++ {
		send(uint64(i), time.Second+time.Duration(i-1)*time.Millisecond)
	}
	ack := report(time.Second + 35*time.Millisecond)
	if q.rtt != 20*time.Millisecond || q.queue != 0 || q.rate.bandwidth != 1320000 || q.flight() != 0 {
		t.Fatal("incorrect burst measurement", q.rtt, q.queue, q.rate.bandwidth, q.flight())
	}
	s.feedback(ack, s.epoch.Add(2*time.Second))
	if q.rtt != 20*time.Millisecond || q.rate.bandwidth != 1320000 {
		t.Fatal("duplicate report produced another sample")
	}
	q.offer(1 << 20)
	for n := uint64(12); n <= 16; n++ {
		at := 3 * time.Second
		q.sent(n, 1200, at, s.epoch.Add(at), true, false)
		rx.add(n, 1200, s.epoch.Add(at+10*time.Millisecond))
	}
	if q.sinceSent(s.epoch) != s.epoch.Add(3*time.Second) {
		t.Fatal("missing outstanding stream packet")
	}
	report(3*time.Second + 20*time.Millisecond)
	if q.all.sent-q.normal.sent != 4 {
		t.Fatal("startup traffic polluted the path comparison", q.normal, q.all)
	}
}

func TestRateCycle(t *testing.T) {
	now := time.Unix(10, 0)
	q := measuredLane(0, now, 50*time.Millisecond, 2e6)
	r := &q.tx.rate
	r.probe(now)
	if r.gain != 1.25 {
		t.Fatal("missing bandwidth probe", r.gain)
	}
	r.advance(now.Add(50*time.Millisecond), now, r.bdp()*2)
	if r.gain != 1.25 {
		t.Fatal("probe ended before a full RTT")
	}
	r.advance(now.Add(51*time.Millisecond), now, r.bdp()*2)
	if r.gain != .75 {
		t.Fatal("missing drain")
	}
	r.advance(now.Add(52*time.Millisecond), now, 0)
	if r.gain != 1 {
		t.Fatal("did not resume after the queue drained")
	}
	r.lossKnown, r.lowLoss = true, .2
	if r.compensation() != 1.25 {
		t.Fatal("did not compensate for background loss")
	}
	r.congested = true
	if r.compensation() != 1 {
		t.Fatal("compensated for congestion")
	}
	r.checkRTT(.5)
	if r.window() != r.bdp()/2 || q.fits(r.window()+1, 2) {
		t.Fatal("probe RTT allowed a second window")
	}
}

func TestPathQuestions(t *testing.T) {
	now := time.Unix(10, 0)
	s := newSession(&wire{}, Config{MTU: 1200}, nil, nil)
	s.lastRead = now
	p := s.paths[0]
	p.tx.rtt, p.tx.deviation, p.tx.measured = 40*time.Millisecond, 5*time.Millisecond, true
	p.tx.all = delivery{sent: 1000, received: 1000}
	p.rx.loss.delivery = delivery{sent: 1000, received: 1000}
	s.asked(p, now)
	a := &p.probing
	if a.need != 3 || a.wait != 60*time.Millisecond {
		t.Fatal("unexpected loss prior", *a)
	}
	p.rx.loss.received = 10
	p.tx.rtt = time.Second
	for i := 1; i < 3; i++ {
		now = now.Add(a.wait)
		if p.checkDead(now) {
			t.Fatal("path declared dead too early")
		}
		s.asked(p, now)
	}
	if a.need != 3 || a.wait != 60*time.Millisecond || p.checkDead(now.Add(a.wait-time.Nanosecond)) || !p.checkDead(now.Add(a.wait)) {
		t.Fatal("probe terms changed during a run", *a)
	}
	if !s.questionAt(p, false, true).IsZero() {
		t.Fatal("probed dead path during a rest with a working path")
	}
	a.asked += 10
	if got := s.questionAt(p, false, false).Sub(now); got != 32*time.Second-3*time.Millisecond {
		t.Fatal("wrong idle retry cap", got)
	}
	p.probing = pathProbe{}
	s.asked(p, now)
	if p.probing.need != 49 {
		t.Fatal("did not account for asymmetric loss", p.probing.need)
	}
}

func TestRateResume(t *testing.T) {
	now := time.Unix(3000, 0)
	var memory pathMemory
	address := netip.MustParseAddr("192.0.2.1")
	memory.remember(address, rateHint{at: now, bandwidth: 20e6, trip: 40 * time.Millisecond, loss: .01})
	for _, tc := range []struct {
		addr  string
		speed float64
	}{
		{"192.0.2.1", 20e6}, {"192.0.2.2", 10e6}, {"192.0.3.1", 5e6},
	} {
		r := memory.lookup(netip.MustParseAddr(tc.addr), now)
		if r == nil || r.hint.bandwidth != tc.speed {
			t.Fatal("wrong path estimate", tc)
		}
	}
	if memory.lookup(address, now.Add(2*time.Hour)) != nil {
		t.Fatal("expired measurement")
	}
	for _, tc := range []struct {
		trip, peak time.Duration
		size       int
		share      float64
		want       resumeStage
	}{
		{100, 100, 1200, 1, resumeSkipped},
		// Exactly 6% loss is allowed even when the byte estimate is fractional.
		{40, 40, 1200, .94, resumeAccepted},
		{40, 40, DefaultMTU, .94, resumeAccepted},
		{40, 40, 1200, .93, resumeRejected},
		{40, 71, 1200, 1, resumeRejected},
	} {
		var r pathRate
		r.init(tc.size)
		r.resume = memory.lookup(address, now)
		r.minimum = tc.trip * time.Millisecond
		r.checkResume(now, r.initial())
		if r.bandwidth != 0 {
			t.Fatal("jumped for a short response")
		}
		r.checkResume(now, r.initial()+1)
		if tc.want != resumeSkipped {
			if r.bandwidth != 10e6 || !r.resuming() {
				t.Fatal("did not start at half rate")
			}
			phase, cycle := r.tag(false, false, false, now, tc.size, r.minimum, true)
			r.resume.longest = tc.peak * time.Millisecond
			r.checkResume(now.Add(r.minimum), 0)
			if r.resume.stage != resumeChecking {
				t.Fatal("decided before the first flight was accounted for")
			}
			r.count(phase, cycle, float64(tc.size), tc.share)
		}
		if r.resume.stage != tc.want {
			t.Fatalf("trip %dms, peak %dms, %d bytes, share %g: got stage %d, want %d",
				tc.trip, tc.peak, tc.size, tc.share, r.resume.stage, tc.want)
		}
	}
}

func TestLinkLearning(t *testing.T) {
	cfg := Config{MTU: DefaultMTU, FEC: true}
	old := newSession(&wire{caps: cfg.capabilities()}, cfg, nil, nil)
	fresh := newSession(&wire{caps: cfg.capabilities()}, cfg, nil, nil)
	old.installPath(newPath(1, nil, cfg.MTU, old.epoch), old.epoch)
	old.paths[0].mtu.limit, old.paths[1].mtu.limit = 1250, 1300
	old.paths[0].tx.rate.add(10e6)
	old.paths[0].tx.roundTrip.current = 50 * time.Millisecond
	q := &old.paths[1].tx
	q.roundTrip.current = 40 * time.Millisecond
	q.rate.add(20e6)
	q.rate.lowLoss, q.rate.lossKnown = .01, true
	q.all = delivery{sent: 100, received: 95}
	old.along.paths[1] = &datagramLoss{sent: 150, through: 148, all: lossCounts{samples: 100, losses: 5}, clean: 20}
	old.removePath(old.paths[1])
	fresh.inheritLink(old)
	r := &fresh.paths[0].tx.rate
	if r.resume == nil || r.resume.hint.bandwidth != 20e6 || r.resume.hint.loss != .01 || r.resume.hint.observed < .049 {
		t.Fatal("lost the best path's measurement")
	}
	if fresh.wireSize() != 1250 || !fresh.paths[0].mtu.due.Equal(fresh.epoch) {
		t.Fatal("did not start at the last safe MTU and schedule a new probe")
	}
	fresh.installPath(newPath(1, nil, cfg.MTU, fresh.epoch), fresh.epoch)
	if fresh.paths[1].mtu.limit != 1300 || fresh.paths[1].tx.rate.resume != nil {
		t.Fatal("the later path should inherit its own MTU only")
	}
	if d := fresh.along.paths[1]; d == nil || d == old.along.paths[1] || d.clean != 20 || d.all.losses != 5 || d.through != 0 || d.sent != 0 {
		t.Fatal("did not separate loss estimates from packet numbers")
	}
	r.minimum = q.roundTrip.current
	r.checkResume(fresh.epoch, r.initial()+1)
	if !r.resuming() || r.bandwidth != 10e6 {
		t.Fatal("did not verify the old rate")
	}
	r.resume.sent, r.resume.received = 1000, 1000
	r.checkResume(fresh.epoch.Add(r.minimum), 0)
	r.add(20e6)
	r.endRound(fresh.epoch.Add(2*r.minimum), 1000, false)
	if r.resume.stage != resumeAccepted || r.filled {
		t.Fatal("used a partial measurement as a capacity limit")
	}
	r.resume = &rateResume{hint: rateHint{bandwidth: 1e6, trip: r.minimum, more: true}}
	r.checkResume(fresh.epoch, r.initial()+1)
	if r.resume.stage != resumeSkipped {
		t.Fatal("tried a partial estimate below the initial window")
	}
}
