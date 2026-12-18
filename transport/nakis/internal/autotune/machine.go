package autotune

import (
	"sync"
	"time"
)

type Machine struct {
	mu        sync.Mutex
	facts     Estimator
	bounds    Bounds
	state     State
	since     time.Time
	hold      time.Duration
	last      Facts
	batch     int
	frame     int
	delay     time.Duration
	window    int
	decisions uint64
	switches  uint64
	events    []Event
}

type Event struct {
	At     time.Time
	From   State
	To     State
	Reason string
}

func New(b Bounds) *Machine {
	if b.BatchMin <= 0 {
		b = DefaultBounds()
	}
	return &Machine{
		bounds: b,
		state:  Warmup,
		since:  time.Now(),
		batch:  clampInt((b.BatchMin+b.BatchMax)/2, b.BatchMin, b.BatchMax),
		frame:  clampInt((b.FrameMin+b.FrameMax)/2, b.FrameMin, b.FrameMax),
		delay:  b.DelayMin * 2,
		window: b.WindowMin * 2,
	}
}

func (m *Machine) Observe(s Sample) Decision {
	f := m.facts.Observe(s)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.last = f
	m.maybeSwitch(f, s)
	next := m.target(f, s)
	m.blend(next)
	m.decisions++
	return m.snapshot()
}

func (m *Machine) maybeSwitch(f Facts, s Sample) {
	now := s.Now
	if now.IsZero() {
		now = time.Now()
	}
	want, reason := m.pick(f, s)
	if want == m.state {
		m.hold = 0
		return
	}
	m.hold++
	minHold := 1
	minAge := 50 * time.Millisecond
	switch want {
	case Blackout, Probe, Congested, Lossy:
		minHold, minAge = 1, 0
	case Recover, Stream:
		minHold, minAge = 1, 20*time.Millisecond
	case Burst, Calm, Warmup:
		minHold, minAge = 2, 120*time.Millisecond
	}
	if m.hold < time.Duration(minHold) || (minAge > 0 && now.Sub(m.since) < minAge) {
		return
	}
	m.events = append(m.events, Event{At: now, From: m.state, To: want, Reason: reason})
	if len(m.events) > 32 {
		m.events = m.events[len(m.events)-32:]
	}
	m.state = want
	m.since = now
	m.switches++
	m.hold = 0
}

func (m *Machine) pick(f Facts, s Sample) (State, string) {
	if m.state == Probe && f.Timeout < 0.12 && f.Stall < 0.12 {
		return Recover, "recovering"
	}
	if m.state == Recover && f.Timeout < 0.03 && f.Stall < 0.10 && f.Goodput > 0 {
		return Stream, "recovered"
	}
	switch {
	case f.Failures >= 2 || f.Timeout > 0.55:
		return Blackout, "link unreachable"
	case f.Failures >= 1 || f.Timeout > 0.15:
		return Probe, "loss detected"
	case f.Stall > 0.22 || (f.RTT > 0 && f.Queue > f.RTT*3/2):
		return Congested, "queue or write stall"
	case f.RTTShort > 0 && f.RTTShort > f.RTTMin*3/2+35*time.Millisecond:
		return Lossy, "rtt spike"
	case f.RTT > 0 && f.Queue > f.RTT*3/4:
		return Congested, "queue building"
	case f.Goodput > 36<<10 && s.QueueBytes >= m.batch/2 && f.Stall < 0.10:
		return Burst, "full batches"
	case (f.Small > 0.45 || s.Small > 0) && s.Streams <= 3:
		return Calm, "interactive traffic"
	case f.Goodput > 0:
		return Stream, "steady transfer"
	default:
		return Warmup, "warming up"
	}
}

type target struct {
	batch, frame, window int
	delay                time.Duration
}

func clampFloat(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func (m *Machine) target(f Facts, s Sample) target {
	b := m.bounds
	rtt := f.RTT
	if rtt <= 0 {
		rtt = 50 * time.Millisecond
	}
	c := 0.0
	if rtt > 0 {
		qr := float64(f.Queue) / float64(rtt)
		if qr > 0.35 {
			c = max(c, clampFloat((qr-0.35)/1.15, 0, 1))
		}
	}
	if f.Stall > 0.05 {
		c = max(c, clampFloat((f.Stall-0.05)/0.35, 0, 1))
	}
	if f.Timeout > 0 {
		c = max(c, clampFloat(f.Timeout*1.8, 0, 1))
	}
	if f.Failures > 0 {
		c = max(c, 0.75)
	}
	baseMax := float64(b.BatchMax)
	baseMin := float64(b.BatchMin)
	qFill := clampFloat(float64(s.QueueBytes)/baseMax, 0, 1)
	bdp := f.Goodput * rtt.Seconds()
	bdpFill := clampFloat(bdp/baseMax, 0, 1)
	demand := max(qFill, bdpFill)
	small := f.Small
	if s.Small > 0 {
		small = 1
	}
	interactive := small > 0.45 || s.Small > 0
	if interactive {
		demand *= 0.15
	}
	ratio := clampFloat(0.12+demand*(1-0.7*c), 0, 1)
	if interactive && ratio > 0.3 {
		ratio = 0.3
	}
	if c < 0.08 && s.QueueBytes >= int(baseMax*0.75) {
		ratio = 1
	}
	if c > 0.55 {
		ratio *= 1 - (c-0.55)/0.45*0.8
	}
	if f.Failures > 0 || f.Timeout > 0.25 {
		ratio = 0
	}
	batch := int(baseMin + (baseMax-baseMin)*ratio)
	streamLimit := b.StreamMax
	if streamLimit < 1 {
		streamLimit = 1
	}
	streams := s.Streams
	if streams < 1 {
		streams = 1
	}
	if streams > streamLimit {
		streams = streamLimit
	}
	frameSpan := float64(b.FrameMax - b.FrameMin)
	frameRatio := clampFloat(float64(batch)/baseMax/clampFloat(float64(streams)/4, 1, 8), 0, 1)
	frame := b.FrameMin + int(frameSpan*frameRatio)
	if interactive && streams > 1 && frame > b.FrameMin*2 {
		frame = b.FrameMin * 2
	}
	if c > 0.5 {
		frame = b.FrameMin
	}
	delayBase := float64(rtt)/10 + float64(f.RTTVar)/6
	if f.Goodput > 0 {
		batchDelay := float64(batch) / f.Goodput * 0.15 * float64(time.Second)
		if batchDelay < delayBase {
			delayBase = batchDelay
		}
	}
	delayF := delayBase * (1 - 0.85*c)
	if c > 0.6 || f.Failures > 0 || f.Timeout > 0.25 {
		delayF = float64(b.DelayMin)
	}
	delay := clampDur(time.Duration(delayF), b.DelayMin, b.DelayMax)
	winSpan := float64(b.WindowMax - b.WindowMin)
	winRatio := 0.0
	if winSpan > 0 {
		winNeed := bdp*1.2 - float64(b.WindowMin)
		if winNeed > 0 {
			winRatio = clampFloat(winNeed/winSpan, 0, 1)
		}
	}
	winRatio *= 1 - 0.75*c
	if f.Failures > 0 || f.Timeout > 0.25 {
		winRatio = 0
	}
	win := b.WindowMin + int(winSpan*winRatio)
	if win < b.WindowMin {
		win = b.WindowMin
	}
	if win > b.WindowMax {
		win = b.WindowMax
	}
	return target{batch: batch, frame: frame, window: win, delay: delay}
}

func (m *Machine) blend(t target) {
	num, den := 1, 2
	shrinking := t.batch < m.batch || t.frame < m.frame || t.delay < m.delay || t.window < m.window
	switch {
	case shrinking:
		num, den = 3, 4
	case m.state == Probe || m.state == Blackout:
		num, den = 1, 1
	case m.state == Burst || m.state == Stream || m.state == Recover:
		num, den = 2, 3
	case m.state == Calm:
		num, den = 1, 3
	}
	if m.state == Probe || m.state == Blackout {
		num, den = 1, 1
	}
	m.batch = blendFrac(m.batch, t.batch, num, den)
	m.frame = blendFrac(m.frame, t.frame, num, den)
	m.window = blendFrac(m.window, t.window, 1, 2)
	m.delay = time.Duration(blendFrac64(int64(m.delay), int64(t.delay), num, den))
}

func blendFrac(old, cur, num, den int) int {
	if old == 0 {
		return cur
	}
	d := int(int64(cur-old) * int64(num) / int64(den))
	if d == 0 {
		if cur > old {
			d = 1
		} else if cur < old {
			d = -1
		}
	}
	return old + d
}

func blendFrac64(old, cur int64, num, den int) int64 {
	if old == 0 {
		return cur
	}
	d := (cur - old) * int64(num) / int64(den)
	if d == 0 {
		if cur > old {
			d = 1
		} else if cur < old {
			d = -1
		}
	}
	return old + d
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func (m *Machine) snapshot() Decision {
	reason := ""
	if len(m.events) > 0 {
		reason = m.events[len(m.events)-1].Reason
	}
	return Decision{
		Batch: m.batch, Frame: m.frame, Delay: m.delay, Window: m.window,
		State: m.state, Reason: reason, Confidence: 0.8,
		Hold: time.Since(m.since), Probe: m.state == Probe || m.state == Blackout,
	}
}

func (m *Machine) State() State {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state
}

func (m *Machine) Facts() Facts {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.last
}

func (m *Machine) Events() []Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Event, len(m.events))
	copy(out, m.events)
	return out
}

func (m *Machine) Recovery() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state == Recover || m.state == Probe
}

func clampDur(v, lo, hi time.Duration) time.Duration {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func min[T ~int | ~int64 | ~uint | ~uint64 | ~float64](a T, rest ...T) T {
	for _, b := range rest {
		if b < a {
			a = b
		}
	}
	return a
}

func max[T ~int | ~int64 | ~uint | ~uint64 | ~float64](a T, rest ...T) T {
	for _, b := range rest {
		if b > a {
			a = b
		}
	}
	return a
}
