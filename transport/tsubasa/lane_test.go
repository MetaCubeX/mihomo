package tsubasa

import (
	"bytes"
	"testing"
	"time"
)

func measuredLane(id byte, now time.Time, trip time.Duration, speed float64) *lane {
	p := newPath(id, nil, DefaultMTU, now)
	q := &p.tx
	q.rtt, q.deviation, q.measured, q.heard = trip, time.Millisecond, true, now
	q.roundTrip.current, q.low.current, q.out = trip, trip/2, trip/2
	q.normal = delivery{sent: 1000, received: 1000}
	q.rate.minimum, q.rate.shortest = trip, trip
	q.rate.filled, q.rate.sampled = true, true
	q.rate.add(speed)
	q.rate.cruise(now)
	return &lane{udpPath: p, epoch: now.Add(-time.Second)}
}

func TestLaneSelection(t *testing.T) {
	now := time.Unix(10, 0)
	low := measuredLane(0, now, 10*time.Millisecond, 1e6)
	fast := measuredLane(1, now, 80*time.Millisecond, 20e6)
	a := scheduler{mask: 3, spread: 2, widest: fast.tx.rate.window(), main: low}
	a.lanes[0], a.lanes[1] = low, fast
	a.chooseMain(1<<20, 1200, now)
	if a.main != fast || a.fastest(1200, 1, now) != low || a.forStream(512, 1200, 1, now) != low {
		t.Fatal("expected bulk and short requests on different paths")
	}
	low.tx.sentBytes = uint64(low.tx.rate.window())
	if a.forStream(512, 1200, 1, now) != fast || a.forStream(512, 1200, 2, now) != low {
		t.Fatal("short response did not respect the available window")
	}
	low.tx.sentBytes = 0
	low.tx.deviation = 90 * time.Millisecond
	if a.forStream(512, 1200, 1, now) != fast {
		t.Fatal("the latency gain did not cover the jitter")
	}
	// The incumbent must lose by more than a quarter of its completion time.
	low.tx.rate.reset(25e6)
	a.chooseMain(32<<20, 1200, now)
	if a.main != fast {
		t.Fatal("switched for a marginal improvement")
	}
	low.tx.rate.reset(32e6)
	a.chooseMain(32<<20, 1200, now)
	if a.main != low {
		t.Fatal("ignored a sustained advantage")
	}
}

func TestLaneCorrelation(t *testing.T) {
	now := time.Unix(10, 0)
	main := measuredLane(0, now, 40*time.Millisecond, 8e6)
	other := measuredLane(1, now, 40*time.Millisecond, 8e6)
	a := scheduler{mask: 3, spread: 2, main: main}
	a.lanes[0], a.lanes[1] = main, other
	for i := 0; i < 160; i++ {
		at := time.Duration(i) * 50 * time.Millisecond
		delay := time.Duration(i%3) * 20 * time.Millisecond
		main.history.add(delayPoint{at, delay}, time.Millisecond)
		other.history.add(delayPoint{at + time.Millisecond, delay + 5*time.Millisecond}, time.Millisecond)
	}
	other.variable, other.shared = other.correlation(main)
	if !other.variable || !other.shared || a.candidate(now, true) != nil {
		t.Fatal("correlated queues treated as independent")
	}
	other.helper = true
	other.tx.rate.standing, main.tx.rate.standing = 20*time.Millisecond, 20*time.Millisecond
	if a.share(other) != minShare {
		t.Fatal("helper did not yield to the common queue")
	}
	a.widen(now, 8<<20, true)
	a.widen(now.Add(9*main.tx.rtt), 8<<20, true)
	if other.helper || other.backoff != 10*time.Second || other.retry.Before(now.Add(10*time.Second)) {
		t.Fatal("a pinned helper did not back off")
	}
	other.history = delayHistory{}
	for i := 32; i < 160; i++ {
		other.history.add(delayPoint{time.Duration(i) * 50 * time.Millisecond, 10 * time.Millisecond}, time.Millisecond)
	}
	other.variable, other.shared = other.correlation(main)
	if !other.variable || other.shared {
		t.Fatal("independent queue classified as shared")
	}
	a.widen(other.retry, 8<<20, true)
	if !other.helper || a.trial != nil {
		t.Fatal("independent lane was not used directly")
	}
}

func TestLaneTrial(t *testing.T) {
	for _, helps := range []bool{false, true} {
		now := time.Unix(10, 0)
		main := measuredLane(0, now, 25*time.Millisecond, 8e6)
		other := measuredLane(1, now, 50*time.Millisecond, 2e6)
		a := scheduler{mask: 3, spread: 2, main: main, longSince: now.Add(-time.Second)}
		a.lanes[0], a.lanes[1] = main, other
		main.tx.rate.sought = now.Add(-time.Millisecond)
		a.widen(now, 8<<20, true)
		if !a.trying(other) || main.tx.rate.freeze.IsZero() {
			t.Fatal("no candidate or no rate freeze")
		}
		for _, l := range []*lane{main, other} {
			l.tx.sent(1, 1200, now.Sub(l.epoch), now, true, false)
		}
		a.widen(now, 8<<20, true)
		if a.trial == nil || a.trial.duration != 50*time.Millisecond {
			t.Fatal("wrong measurement interval")
		}
		for i := 0; i <= 4; i++ {
			at := now.Add(time.Duration(i) * 50 * time.Millisecond)
			for _, l := range []*lane{main, other} {
				l.tx.oldest = 0
				l.tx.last.arrived = at.Sub(l.epoch)
			}
			if i > 0 {
				main.tx.last.bytes += 300000
				other.tx.last.bytes += 100000
				if i%2 == 0 && helps {
					main.tx.last.bytes += 100000
				}
			}
			a.widen(at, 8<<20, true)
			if a.trial == nil || a.trial.extra != (i%2 == 1) {
				t.Fatal("trial did not alternate", i)
			}
		}
		a.widen(now.Add(201*time.Millisecond), 8<<20, true)
		if a.trial != nil || other.helper != helps || !main.tx.rate.freeze.IsZero() || !other.tx.rate.freeze.IsZero() {
			t.Fatal("incorrect trial decision", helps)
		}
		if helps && other.tx.rate.gain != 2 || !helps && other.backoff != 10*time.Second {
			t.Fatal("incorrect post-trial pacing")
		}
	}
}

func TestShortCopy(t *testing.T) {
	now := time.Now()
	s := newSession(&wire{client: true, caps: capShort}, Config{MTU: DefaultMTU}, nil, nil)
	s.paths[0] = measuredLane(0, now, 10*time.Millisecond, 2e6).udpPath
	s.paths[1] = measuredLane(1, now, 20*time.Millisecond, 2e6).udpPath
	s.paths[1].tx.heard = now.Add(-2 * time.Second)
	m := s.newMux(1)
	c, err := m.open("example.org:443")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.Write([]byte("GET /")); err != nil {
		t.Fatal(err)
	}
	m.rx.accept(streamPacket{number: 1, base: 1}, now)
	m.rx.ackAt = now.Add(time.Millisecond)
	frame := nextStreamFrame(t, m)
	original, ok := parseStreamPacket(frame[streamHeaderSize:])
	if !ok || original.ack == nil {
		t.Fatal("missing piggybacked report")
	}
	select {
	case copyFrame := <-s.out:
		p, ok := parseStreamPacket(copyFrame.data[streamHeaderSize:])
		if !ok || !p.copied || !copyFrame.filler || copyFrame.path != s.paths[1] || !bytes.Equal(p.body, original.body) || p.ack == nil || p.ack.largest != original.ack.largest {
			t.Fatal("a stale spare should receive a marked copy with the same packet number")
		}
	default:
		t.Fatal("no short copy")
	}
	s.wire.caps = 0
	s.steady = 1
	if mask, _, spread := s.streamPaths(now); mask != 2 || spread != 1 {
		t.Fatal("legacy peer used more than the steady lane", mask, spread)
	}
}

func TestLaneLearning(t *testing.T) {
	s := newSession(&wire{caps: capShort}, Config{MTU: DefaultMTU}, nil, nil)
	now := s.epoch
	m := s.newMux(1)
	m.refresh(now)
	l := m.lanes[0]
	l.burst.rate, l.burst.first = 1e6, now
	l.losses.add(100, 15, now)
	l.next = now.Add(time.Second)
	l.retry = now.Add(time.Minute)
	m.main = l
	m.stop(errSessionClosed)
	next := s.newMux(2)
	next.refresh(now)
	learned := next.lanes[0]
	if learned == l || next.main != learned || learned.losses != l.losses || learned.burst.rate != l.burst.rate || learned.retry != l.retry {
		t.Fatal("lost lane measurements")
	}
	if !learned.next.IsZero() || !learned.burst.first.IsZero() {
		t.Fatal("inherited an active burst")
	}
}
