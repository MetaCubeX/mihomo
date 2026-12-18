package autotune

import "time"

type State uint8

const (
	Warmup State = iota
	Calm
	Stream
	Burst
	Lossy
	Congested
	Blackout
	Probe
	Recover
)

func (s State) String() string {
	switch s {
	case Warmup:
		return "warmup"
	case Calm:
		return "calm"
	case Stream:
		return "stream"
	case Burst:
		return "burst"
	case Lossy:
		return "lossy"
	case Congested:
		return "congested"
	case Blackout:
		return "blackout"
	case Probe:
		return "probe"
	case Recover:
		return "recover"
	}
	return "?"
}

type Sample struct {
	RTT        time.Duration
	QueueBytes int
	Streams    int
	Carriers   int
	Idle       int
	Urgent     int
	Small      int
	Bytes      int
	Took       time.Duration
	Success    bool
	Now        time.Time
}

type Facts struct {
	RTT        time.Duration
	RTTShort   time.Duration
	RTTVar     time.Duration
	RTTMin     time.Duration
	Queue      time.Duration
	Goodput    float64
	Stall      float64
	Small      float64
	Timeout    float64
	Failures   int
	Successes  int
	LastNeeded bool
	At         time.Time
}

type Bounds struct {
	BatchMin  int
	BatchMax  int
	FrameMin  int
	FrameMax  int
	DelayMin  time.Duration
	DelayMax  time.Duration
	WindowMin int
	WindowMax int
	StreamMax int
}

type Decision struct {
	Batch      int
	Frame      int
	Delay      time.Duration
	Window     int
	State      State
	Reason     string
	Confidence float64
	Hold       time.Duration
	Probe      bool
}

func DefaultBounds() Bounds {
	return BoundsFor(20<<10, 256<<10, 8<<20, 1024)
}

func BoundsFor(pack, window, maxWindow, maxStreams int) Bounds {
	if pack <= 0 {
		pack = 20 << 10
	}
	if pack < 1024 {
		pack = 1024
	}
	if pack > 65535 {
		pack = 65535
	}
	floor := pack / 8
	if floor < 1024 {
		floor = 1024
	}
	if floor > pack {
		floor = pack
	}
	frameMax := pack / 2
	if frameMax < 1024 {
		frameMax = 1024
	}
	if frameMax > 16<<10 {
		frameMax = 16 << 10
	}
	frameMin := frameMax / 8
	if frameMin < 512 {
		frameMin = 512
	}
	if frameMin > 2048 {
		frameMin = 2048
	}
	if frameMin > frameMax {
		frameMin = frameMax
	}
	if window <= 0 {
		window = 256 << 10
	}
	if maxWindow < window {
		maxWindow = window
	}
	if maxStreams < 1 {
		maxStreams = 1
	}
	return Bounds{
		BatchMin:  floor,
		BatchMax:  pack,
		FrameMin:  frameMin,
		FrameMax:  frameMax,
		DelayMin:  120 * time.Microsecond,
		DelayMax:  2 * time.Millisecond,
		WindowMin: window,
		WindowMax: maxWindow,
		StreamMax: maxStreams,
	}
}
