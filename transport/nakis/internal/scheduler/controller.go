package scheduler

import (
	"sync"
	"time"

	"github.com/metacubex/mihomo/transport/nakis/internal/autotune"
)

type snapshot struct {
	batch      int
	frame      int
	delay      time.Duration
	window     int
	flushes    uint64
	bytes      uint64
	frames     uint64
	stalls     uint64
	small      uint64
	urgentHits uint64
	rtt        time.Duration
	rttMin     time.Duration
	rttVar     time.Duration
	queue      time.Duration
	goodput    float64
	mode       Mode
}

type controller struct {
	opt      Options
	mu       sync.Mutex
	batch    int
	frame    int
	delay    time.Duration
	window   int
	mode     Mode
	rtt      time.Duration
	rttMin   time.Duration
	rttVar   time.Duration
	queue    time.Duration
	stall    float64
	goodput  float64
	smallPct float64
	shape    []Range
	pack     int
	tail     int
	lull     time.Duration
	stats    snapshot
	history  *ring[Sample]
	auto     *autotune.Machine
	dec      autotune.Decision
}

func newController(o Options) *controller {
	if o.FloorBatch <= 0 {
		o.FloorBatch = DefaultOptions().FloorBatch
	}
	if o.CeilBatch < o.FloorBatch {
		o.CeilBatch = DefaultOptions().CeilBatch
	}
	if o.StartBatch < o.FloorBatch || o.StartBatch > o.CeilBatch {
		o.StartBatch = clampInt(o.StartBatch, o.FloorBatch, o.CeilBatch)
	}
	if o.MinFrame <= 0 {
		o.MinFrame = 2 << 10
	}
	if o.MaxFrame < o.MinFrame {
		o.MaxFrame = 16 << 10
	}
	if o.MinDelay <= 0 {
		o.MinDelay = 120 * time.Microsecond
	}
	if o.MaxDelay < o.MinDelay {
		o.MaxDelay = 2 * time.Millisecond
	}
	if o.History < 4 {
		o.History = 32
	}
	if o.Hold < 1 {
		o.Hold = 4
	}
	bounds := autotune.BoundsFor(o.Pack, o.Window, o.MaxWindow, o.MaxStreams)
	auto := o.Tuner
	if auto == nil {
		auto = autotune.New(bounds)
	}
	win := o.Window
	if win <= 0 {
		win = bounds.WindowMin
	}
	initFrame := clampInt((o.MinFrame+o.MaxFrame)/2, o.MinFrame, o.MaxFrame)
	return &controller{
		opt:     o,
		batch:   o.StartBatch,
		frame:   initFrame,
		delay:   o.MinDelay * 2,
		window:  win,
		mode:    ModeCalm,
		history: newRing[Sample](o.History),
		auto:    auto,
		dec: autotune.Decision{
			Batch:  o.StartBatch,
			Frame:  initFrame,
			Delay:  o.MinDelay * 2,
			Window: win,
			State:  autotune.Warmup,
		},
		shape: o.Shape,
		pack:  o.Pack,
		tail:  o.Tail,
		lull:  o.Lull,
	}
}

func modeForState(s autotune.State) Mode {
	switch s {
	case autotune.Burst:
		return ModeBulk
	case autotune.Congested, autotune.Blackout, autotune.Probe:
		return ModeConstrained
	case autotune.Warmup, autotune.Calm:
		return ModeCalm
	case autotune.Recover:
		return ModeInteractive
	default:
		return ModeMixed
	}
}

func (c *controller) plan(in Input) Plan {
	c.mu.Lock()
	defer c.mu.Unlock()
	if in.RTT > 0 {
		d := int64(in.RTT)
		c.rtt = time.Duration(ewma(int64(c.rtt), d, 8))
		if c.rttMin == 0 || in.RTT < c.rttMin {
			c.rttMin = in.RTT
		}
		diff := in.RTT - c.rtt
		if diff < 0 {
			diff = -diff
		}
		c.rttVar = durationEWMA(c.rttVar, diff, 4)
	}
	c.observeQueue(in)
	p := Plan{
		Batch: c.batch,
		Frame: c.frame,
		Mode:  c.mode,
	}
	if in.Urgent > 0 {
		c.stats.urgentHits++
		p.Urgent = true
		p.Delay = 0
		return p
	}
	if in.Queued <= 0 {
		return p
	}
	interactive := in.Small > 0 && in.Streams > 1
	if !interactive && in.Queued >= 4096 {
		p.Delay = c.delayFor(in)
	}
	if in.Gap >= c.lull && c.lull > 0 {
		p.Delay = 0
	}
	if c.pack > 0 && p.Batch > c.pack {
		p.Batch = c.pack
	}
	if c.tail > 0 && in.Queued < p.Batch+c.tail {
		p.Batch = max(in.Queued, 2048)
	}
	if in.Queued < p.Batch {
		p.Batch = clampInt(in.Queued, 2048, p.Batch)
	}
	if interactive {
		p.Frame = min(p.Frame, 4<<10)
	} else if in.Streams > 0 {
		want := in.Queued / max(in.Streams, 1)
		p.Frame = clampInt(want, c.opt.MinFrame, c.frame)
	}
	p.Frame = clampInt(p.Frame, c.opt.MinFrame, c.opt.MaxFrame)
	if p.Batch > c.opt.CeilBatch {
		p.Batch = c.opt.CeilBatch
	}
	if p.Batch < 2048 {
		p.Batch = 2048
	}
	return p
}

func (c *controller) observeQueue(in Input) {
	q := 0
	if in.Queued > 0 {
		rate := c.goodput
		if rate < 1 {
			rate = 64 << 10
		}
		q = int(float64(in.Queued) / rate * float64(time.Second))
	}
	c.queue = durationEWMA(c.queue, time.Duration(q), 8)
}

func (c *controller) delayFor(in Input) time.Duration {
	if in.Urgent > 0 {
		return 0
	}
	base := c.delay
	if base <= 0 {
		base = c.opt.MinDelay
	}
	if c.rtt > 0 && c.queue > 0 {
		switch {
		case c.queue > c.rtt:
			return 0
		case c.queue > c.rtt*3/4:
			base /= 4
		case c.queue > c.rtt/2:
			base /= 2
		}
	}
	if c.stall > 0.15 {
		base /= 2
	}
	if in.Streams >= 8 {
		base = base * 3 / 4
	}
	return clampDur(base, c.opt.MinDelay, c.opt.MaxDelay)
}

func (c *controller) report(s Sample) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if s.At.IsZero() {
		s.At = time.Now()
	}
	if s.RTT == 0 {
		s.RTT = c.rtt
	}
	c.history.push(s)
	if s.Success && s.Bytes > 0 && s.Took > 0 {
		bp := float64(s.Bytes) / s.Took.Seconds()
		c.goodput = ewmaFloat(c.goodput, bp, 8)
	}
	if s.RTT > 0 {
		c.rtt = durationEWMA(c.rtt, s.RTT, 8)
	}
	ref := c.rtt
	if ref <= 0 {
		ref = 50 * time.Millisecond
	}
	st := 0.0
	if s.Took > ref*2 {
		st = 1
	} else if s.Took > ref {
		st = 0.5
	}
	c.stall = ewmaFloat(c.stall, st, 8)
	if s.Bytes <= 1200 {
		c.stats.small++
		c.smallPct = ewmaFloat(c.smallPct, 1, 16)
	} else {
		c.smallPct = ewmaFloat(c.smallPct, 0, 16)
	}
	if !s.Success || st > 0 {
		c.stats.stalls++
	}
	if s.Bytes > 0 {
		c.stats.bytes += uint64(s.Bytes)
	}
	if s.Frames > 0 {
		c.stats.frames += uint64(s.Frames)
	}
	c.stats.flushes++
	dec := c.auto.Observe(autotune.Sample{
		RTT: s.RTT, QueueBytes: s.Queued, Streams: s.Streams, Small: s.Small, Urgent: s.Urgent,
		Bytes: s.Bytes, Took: s.Took, Success: s.Success, Now: s.At,
	})
	c.dec = dec
	c.batch = clampInt(dec.Batch, c.opt.FloorBatch, c.opt.CeilBatch)
	c.frame = clampInt(dec.Frame, c.opt.MinFrame, c.opt.MaxFrame)
	if dec.Delay > 0 {
		c.delay = clampDur(dec.Delay, c.opt.MinDelay, c.opt.MaxDelay)
	}
	if dec.Window > 0 {
		lo := c.opt.Window
		if lo <= 0 {
			lo = 256 << 10
		}
		hi := c.opt.MaxWindow
		if hi < lo {
			hi = lo
		}
		c.window = clampInt(dec.Window, lo, hi)
	}
	c.mode = modeForState(dec.State)
	c.stats.batch = c.batch
	c.stats.frame = c.frame
	c.stats.delay = c.delay
	c.stats.mode = c.mode
	c.stats.rtt = c.rtt
	c.stats.rttMin = c.rttMin
	c.stats.rttVar = c.rttVar
	c.stats.queue = c.queue
	c.stats.goodput = c.goodput
	c.stats.window = c.window
}

func ewmaFloat(old, cur float64, shift int) float64 {
	if old == 0 {
		return cur
	}
	return old + (cur-old)/float64(shift)
}

func (c *controller) snapshot() snapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.stats
	s.mode = c.mode
	s.batch = c.batch
	s.frame = c.frame
	s.delay = c.delay
	s.rtt = c.rtt
	s.rttMin = c.rttMin
	s.rttVar = c.rttVar
	s.queue = c.queue
	s.goodput = c.goodput
	return s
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
