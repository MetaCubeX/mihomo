package tsubasa

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sort"
	"time"

	"github.com/metacubex/randv2"
)

const (
	calibrationRound    = 600 * time.Millisecond
	calibrationRetry    = 15 * time.Second
	calibrationInterval = 5 * time.Minute

	probeSizeOffset        = 1 + 4 // type, round
	probeHeaderSize        = probeSizeOffset + 2
	probeRequestHeaderSize = 1 + 4 + 1 // type, round, entry count
	probeEntrySize         = 2 + 1     // size, repetitions
)

// Calibration controls the client's probe requests. Sizes are UDP payload
// lengths, capped by the session's maximum UDP payload.
type Calibration struct {
	Sizes        []int
	MinWire      int
	MaxWire      int
	Repeat       int
	RoundTimeout time.Duration
	Interval     time.Duration
}

func (c Calibration) validate(mtu int) error {
	if c.MaxWire != 0 {
		if c.MaxWire < mtuFloor || c.MaxWire > mtu {
			return fmt.Errorf("tsubasa: calibrate-max must be between %d and mtu", mtuFloor)
		}
		mtu = c.MaxWire
	}
	if c.MinWire < 0 || c.MinWire > mtu || c.Repeat < 0 || c.Repeat > math.MaxUint8 ||
		c.RoundTimeout < 0 || c.Interval < 0 || len(c.Sizes) > math.MaxUint8 {
		return errors.New("tsubasa: invalid calibration settings")
	}
	return nil
}

func (c Calibration) forMTU(ceiling int) Calibration {
	if c.MaxWire == 0 || c.MaxWire > ceiling {
		c.MaxWire = ceiling
	}
	if c.MinWire == 0 {
		c.MinWire = 48
	}
	c.MinWire = min(c.MinWire, c.MaxWire)
	if c.Repeat == 0 {
		c.Repeat = 3
	}
	if c.RoundTimeout == 0 {
		c.RoundTimeout = calibrationRound
	}
	if c.Interval == 0 {
		c.Interval = calibrationInterval
	}
	return c
}

// The active search measures traffic towards the client. The path MTU
// estimator independently checks packets sent in the other direction.
type calibration struct {
	requested, running, known bool
	next, ready               time.Time
	retry, rest               time.Duration
	generation                uint32
	replies                   map[int]int
	limit                     int
	answer                    probeReply
}

type probeReply struct {
	generation uint32
	path       byte
	sizes      []uint16
}

// Only reconnects with unchanged settings can reuse a completed survey.
func (s *session) inheritCalibration(old *session) {
	if old.cal.known && !s.config.DisableCalibration && s.applySizes(old.avoidLow, old.avoidHigh, old.cal.limit) {
		s.cal.known, s.cal.limit = true, old.cal.limit
		s.cal.next, s.cal.ready, s.cal.rest = old.cal.next, old.cal.ready, old.cal.rest
	}
}

func (s *session) checkLengths() {
	if s.plan != nil {
		if !s.config.DisableCalibration && !s.cal.running {
			s.cal.requested = true
			s.reschedule()
		}
	} else if s.server != nil {
		for i := 0; i < 3; i++ {
			s.enqueue(outboundFrame{data: s.probeFrame(0, 100+randv2.IntN(100)), filler: true})
		}
	}
}

func (s *session) probeFrame(round uint32, size int) []byte {
	b := make([]byte, size-s.wire.overhead())
	b[0] = frameProbe
	be.PutUint32(b[1:], round)
	be.PutUint16(b[probeSizeOffset:], uint16(size))
	return b
}

// Keep one survey's shuffled lengths. Allocate each reply only when the
// path has room for it, even if the peer requested more than a queueful.
func (s *session) probes(path *udpPath, b []byte) {
	r := cursor{b: b}
	round, n := r.u32(), r.u8()
	if r.bad || len(r.b) < probeEntrySize*int(n) {
		return
	}
	a := &s.cal.answer
	if a.generation != round {
		*a = probeReply{generation: round}
	}
	a.path = path.id
	start := len(a.sizes)
	for ; n > 0; n-- {
		size, count := r.u16(), r.u8()
		if size < s.wire.overhead()+probeHeaderSize || size > s.config.MTU {
			continue
		}
		// Both the number of lengths and the repeat count are one byte.
		for ; count > 0 && len(a.sizes) < math.MaxUint8*math.MaxUint8; count-- {
			a.sizes = append(a.sizes, uint16(size))
		}
	}
	sizes := a.sizes[start:]
	randv2.Shuffle(len(sizes), func(i, j int) { sizes[i], sizes[j] = sizes[j], sizes[i] })
	s.reschedule()
}

func (s *session) sendProbes() {
	a := &s.cal.answer
	p := s.paths[a.path]
	for p != nil && len(a.sizes) > 0 {
		if p.full() {
			return
		}
		i := len(a.sizes) - 1
		size := int(a.sizes[i])
		a.sizes = a.sizes[:i]
		// Autotune may have added a prefix while the writer was full.
		if size >= s.wire.overhead()+probeHeaderSize {
			s.queueFrame(p, outboundFrame{data: s.probeFrame(a.generation, size), filler: true})
		}
	}
	a.sizes = nil
}

func (s *session) receivedProbe(body []byte) {
	if s.plan == nil || len(body) < probeHeaderSize-1 {
		return
	}
	run := be.Uint32(body)
	if run == 0 {
		s.checkLengths()
	} else if run == s.cal.generation && s.cal.replies != nil {
		s.cal.replies[int(be.Uint16(body[probeSizeOffset-1:]))]++
	}
}

func (s *session) calibrate(now, next time.Time) time.Time {
	c := &s.cal
	if s.plan == nil || c.running || s.config.DisableCalibration {
		return next
	}
	due := c.next
	if c.requested && (due.IsZero() || c.ready.Before(due)) {
		due = c.ready
	}
	if due.IsZero() && !c.requested || now.Before(due) {
		return earlier(next, due)
	}
	c.running, c.requested = true, false
	s.workers.Add(1)
	go s.survey(s.plan, s.wire.id, s.config.Calibration.forMTU(s.baseMTU), !s.config.DisablePMTU)
	return next
}

// Only one question can be outstanding. A link change cancels both the
// question and its result, leaving the last confirmed sizes intact.
func (s *session) survey(plan *pathPlan, id uint32, settings Calibration, pmtu bool) {
	defer s.workers.Done()
	ask := func(sizes []int, count int) map[int]int {
		s.mu.Lock()
		if plan.ctx.Err() != nil || s.plan != plan || s.wire.id != id || plan.gone {
			s.mu.Unlock()
			return nil
		}
		c := &s.cal
		c.generation++
		c.replies = make(map[int]int)
		// Split only when the request itself would exceed the path MTU.
		// Each entry carries both the requested size and its repeat count.
		order := randv2.Perm(len(sizes))
		perPacket := max(1, (s.payloadLimit()-probeRequestHeaderSize)/probeEntrySize)
		for len(order) > 0 {
			n := min(len(order), perPacket)
			b := be.AppendUint32([]byte{frameProbeRequest}, c.generation)
			b = append(b, byte(n))
			for _, i := range order[:n] {
				b = append(be.AppendUint16(b, uint16(sizes[i])), byte(count))
			}
			if !s.emit(b) {
				c.replies = nil
				s.mu.Unlock()
				return nil
			}
			order = order[n:]
		}
		s.mu.Unlock()

		timer := time.NewTimer(settings.RoundTimeout)
		defer timer.Stop()
		select {
		case <-plan.ctx.Done():
			return nil
		case <-timer.C:
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if plan != s.plan || plan.gone {
			return nil
		}
		replies := c.replies
		c.replies = nil
		return replies
	}
	search := sizeSearch{ask: ask, settings: settings}
	low, high, limit, ok := search.run(plan.ctx, pmtu)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.plan != plan || plan.ctx.Err() != nil {
		return
	}
	now := time.Now()
	c := &s.cal
	c.running, c.replies = false, nil
	if plan.gone {
		s.reschedule()
		return
	}
	interval := time.Duration((.8 + .4*randv2.Float64()) * float64(settings.Interval))
	if !ok || !s.applySizes(low, high, limit) {
		c.retry = min(interval, max(calibrationRetry, 2*c.retry))
		c.next = now.Add(c.retry)
		s.reschedule()
		return
	}
	c.retry, c.next, c.known, c.limit = 0, time.Time{}, true, limit
	s.announceSizes()
	found := high > 0 || limit < settings.MaxWire
	if found || s.wire.caps&capShort == 0 {
		c.next = now.Add(interval)
	}
	if found || c.rest == 0 {
		c.rest = calibrationRetry
	}
	c.ready = now.Add(c.rest)
	if !found {
		c.rest = min(2*c.rest, settings.Interval)
	}
	s.reschedule()
}

type sizeSearch struct {
	ask      func([]int, int) map[int]int
	settings Calibration
	control  int
}

// A round without a control reply says nothing about the candidate size.
// Estimate ordinary loss from the usable rounds and stop once that rate
// gives less than a one-in-a-million chance of missing every candidate.
func (q *sizeSearch) test(n int) (passed, answered bool) {
	const (
		maxSilent  = 8
		maxRounds  = 24
		maxRepeat  = 16
		falseAlarm = 1e-6
	)
	sizes := []int{n, q.control}
	if n == q.control {
		sizes = sizes[:1]
	}
	batch := q.settings.Repeat
	var trials, lost, silent int
	for rounds := maxRounds; rounds > 0; rounds-- {
		replies := q.ask(sizes, batch)
		switch {
		case replies == nil:
			return false, false
		case replies[n] > 0:
			return true, true
		case replies[q.control] == 0:
			silent++
			if silent == maxSilent {
				return false, false
			}
		default:
			silent = 0
			trials += batch
			lost += max(0, batch-replies[q.control])
			p := sparseLoss(uint64(lost), uint64(trials))
			remaining := attemptsForLoss(p, falseAlarm) - trials
			if remaining <= 0 {
				return false, true
			}
			batch = min(maxRepeat, max(remaining, q.settings.Repeat))
		}
	}
	return false, false
}

// Find adjacent lengths on opposite sides of a transition.
func (q *sizeSearch) edge(left, right int, leftPass bool) (int, int, bool) {
	for right-left > 1 {
		mid := (left + right) / 2
		pass, ok := q.test(mid)
		if !ok {
			return 0, 0, false
		}
		if pass == leftPass {
			left = mid
		} else {
			right = mid
		}
	}
	return left, right, true
}

func (c Calibration) sweepSizes() []int {
	base := []int{64, 128, 256, 320, 384, 448, 512, 576, 704, 896, 1152, 1400}
	if len(c.Sizes) != 0 {
		base = append([]int(nil), c.Sizes...)
		sort.Ints(base)
	}
	unique := base[:0]
	for _, size := range base {
		if size > 0 {
			size = min(c.MaxWire, max(c.MinWire, size))
			if len(unique) == 0 || unique[len(unique)-1] != size {
				unique = append(unique, size)
			}
		}
	}
	if len(unique) == 0 {
		unique = append(unique, c.MinWire)
	}
	base = unique
	sizes := make([]int, 0, len(base))
	for i, size := range base {
		width := 16
		if i > 0 {
			width = min(width, (size-base[i-1])/4)
		}
		if i+1 < len(base) {
			width = min(width, (base[i+1]-size)/4)
		}
		n := min(c.MaxWire, max(c.MinWire, size+randv2.IntN(2*width+1)-width))
		if len(sizes) == 0 || n != sizes[len(sizes)-1] {
			sizes = append(sizes, n)
		}
	}
	return sizes
}

func (q *sizeSearch) run(ctx context.Context, discover bool) (low, high, limit int, ok bool) {
	sizes := q.settings.sweepSizes()
	var counts map[int]int
	for i := 0; i < 8 && q.control == 0 && ctx.Err() == nil; i++ {
		counts = q.ask(sizes, q.settings.Repeat)
		if counts == nil {
			return
		}
		for _, size := range sizes {
			if counts[size] > 0 {
				q.control = size
				break
			}
		}
	}
	if q.control == 0 {
		return
	}
	passes := make([]bool, len(sizes))
	for i, size := range sizes {
		if counts[size] != 0 {
			passes[i] = true
		} else if passes[i], ok = q.test(size); !ok {
			return
		}
	}
	limit = q.settings.MaxWire
	for i := 1; i < len(sizes); i++ {
		if low == 0 && passes[i-1] && !passes[i] {
			_, low, ok = q.edge(sizes[i-1], sizes[i], true)
			if !ok {
				return
			}
			high = limit
		} else if low != 0 && passes[i] {
			high, _, ok = q.edge(sizes[i-1], sizes[i], false)
			if !ok {
				return
			}
			break
		}
	}
	if !discover {
		return low, high, limit, true
	}
	pass, ok := q.test(limit)
	floor := max(q.settings.MinWire, high+1)
	if !ok || pass || floor >= limit {
		return
	}
	if pass, ok = q.test(floor); ok && pass {
		limit, _, ok = q.edge(floor, limit, true)
	}
	return
}
