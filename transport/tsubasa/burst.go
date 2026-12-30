package tsubasa

import "time"

// Compare rates one burst probe step apart.
const burstGrowth = 1.25

// A stream resuming after a pause often has a whole response ready. Learn
// how quickly that first burst can go without building a queue or losing
// more than slower bursts. Persistent transfers use the regular pacer.
type burstRate struct {
	rate, pace, retry float64
	limited, testing  bool
	wait, good, bad   int
	history           [16]burstSample
	index             int

	first, last         time.Time
	ended               bool
	queue               time.Duration
	bytes, trail, extra int
	packets, known      uint64
	lost                float64
}

type burstSample struct {
	speed, loss float64
	size        int
}

func (b *burstRate) start(speed float64, n int, trip time.Duration, now time.Time) {
	b.first, b.ended, b.testing = now, false, false
	b.packets, b.known, b.lost = 0, 0, 0
	b.queue, b.bytes, b.trail, b.extra = -1, 0, 0, 0
	switch {
	case b.rate == 0:
		b.pace = max(speed, 4*float64(min(n, 256<<10))/trip.Seconds())
	case b.retry > 0:
		b.pace, b.testing = b.retry, true
	case !b.limited:
		b.pace, b.testing = max(speed, startupGain*b.rate), true
	case b.good >= b.wait:
		b.pace, b.testing = burstGrowth*b.rate, true
	default:
		b.pace = b.rate
	}
}

func (b *burstRate) sent(n int, member bool, now time.Time) {
	b.extra += n
	b.trail++
	if member {
		b.bytes += b.extra
		b.packets += uint64(b.trail)
		b.last = now
		b.trail, b.extra = 0, 0
	}
}

func (b *burstRate) feedback(n, lost uint64, q *pathQuality) {
	if b.first.IsZero() || b.known >= b.packets {
		return
	}
	if b.queue < 0 {
		b.queue = q.queue
	}
	observed := min(n, b.packets-b.known)
	b.known += observed
	b.lost += float64(lost) * float64(observed) / float64(n)
	b.review(q)
}

func (b *burstRate) expire(now time.Time, q *pathQuality) {
	if !b.first.IsZero() && !b.ended && now.Sub(b.first) > q.rtt && (q.rtt > 0 || now.Sub(b.first) > initialRTT) {
		b.end(q)
	}
}

func (b *burstRate) end(q *pathQuality) {
	if !b.first.IsZero() && !b.ended {
		b.ended = true
		b.review(q)
	}
}

func (b *burstRate) worst() float64 {
	var loss float64
	for _, s := range b.history {
		if s.speed <= b.pace*startupGain {
			loss = max(loss, s.loss)
		}
	}
	return loss
}

// Estimate background loss from slower bursts. If a faster burst sent
// at least as much with comparable loss, do not penalize this rate.
func (b *burstRate) background(speed, loss float64) float64 {
	base := 1.
	for _, sample := range b.history {
		if sample.speed <= 0 || sample.loss >= 1 {
			continue
		}
		switch {
		case sample.speed*burstGrowth <= speed:
			base = min(base, sample.loss)
		case sample.speed >= burstGrowth*speed && sample.size >= b.bytes:
			if loss >= (1/burstGrowth)*sample.loss {
				return loss
			}
		}
	}
	if base == 1 {
		return 0
	}
	return base
}

func (b *burstRate) review(q *pathQuality) {
	if !b.ended || b.known < b.packets {
		return
	}
	elapsed := max(b.last.Sub(b.first), transferTime(b.bytes, b.pace))
	b.first = time.Time{}
	if b.packets == 0 || elapsed <= 0 {
		return
	}
	loss := b.lost / float64(b.packets)
	if float64(b.bytes)*(1-loss) < float64(10*q.rate.mss) {
		return
	}
	speed := float64(b.bytes) / elapsed.Seconds()
	base := b.background(speed, loss)
	b.history[b.index] = burstSample{speed, loss, b.bytes}
	b.index = (b.index + 1) % len(b.history)
	growth := q.queue - b.queue
	if growth < max(time.Millisecond, elapsed/4) {
		growth = 0
	}
	delivered := min(1., (1-loss)/(1-min(.8, base))) * float64(elapsed) / float64(elapsed+growth)
	estimate := max(q.rate.bandwidth, speed*delivered)
	good, brief := delivered >= .8, elapsed < q.rtt/32
	if good && speed < .8*b.pace {
		return
	}
	b.bad++
	if good {
		b.bad = 0
	}
	switch {
	case !b.limited && good:
		b.retry = 0
		if !brief {
			b.rate = estimate
		} else if b.rate == 0 {
			b.rate = estimate / startupGain
		}
	case !b.limited && b.bad < 2:
		b.retry = b.pace
	case !b.limited || b.testing && good && estimate > b.rate*1.125:
		b.limited, b.wait, b.rate, b.retry, b.good, b.bad = true, 1, estimate, 0, 0, 0
	case b.testing:
		b.wait, b.good, b.bad = min(64, b.wait*2), 0, 0
	case b.bad > 2 || b.bad > 1 && b.good == 0:
		b.rate, b.retry, b.good, b.bad = estimate, 0, 0, 0
	case good && !brief:
		b.good++
	}
}

func (m *mux) sendingRate(l *lane, now time.Time, size int, data, member bool, repair *outputStripe) float64 {
	speed := l.tx.rate.pace(l.tx.rtt)
	if m.trying(l) {
		speed = min(speed, trialShare*m.main.tx.rate.bandwidth)
	}
	speed *= m.share(l)
	b := &l.burst
	// A short tail of a previous stream need not delay a fresh burst.
	rested := l.tx.flight() == 0 || m.tx.unsettled < int64(l.tx.rate.mss) && l.tx.flight() < l.tx.rate.initial()/2
	if data && rested && m.longSince.IsZero() && (b.first.IsZero() || b.ended) {
		b.start(speed, m.tx.backlog+size, l.trip(), now)
	}
	if !b.first.IsZero() && !b.ended {
		b.sent(size, member, now)
		return b.pace
	}
	if repair != nil && repair.burst && b.rate > 0 {
		return b.rate
	}
	if b.limited && l.tx.limitedUntil > 0 && !l.tx.rate.filled {
		speed = min(speed, burstGrowth*max(b.rate, l.tx.rate.bandwidth))
	}
	return speed
}
