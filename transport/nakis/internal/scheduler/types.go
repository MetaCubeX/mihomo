package scheduler

import (
	"github.com/metacubex/mihomo/transport/nakis/internal/autotune"
	"time"
)

type Mode uint8

const (
	ModeCalm Mode = iota
	ModeInteractive
	ModeMixed
	ModeBulk
	ModeConstrained
)

func (m Mode) String() string {
	switch m {
	case ModeCalm:
		return "calm"
	case ModeInteractive:
		return "interactive"
	case ModeMixed:
		return "mixed"
	case ModeBulk:
		return "bulk"
	case ModeConstrained:
		return "constrained"
	}
	return "?"
}

type Options struct {
	FloorBatch int
	CeilBatch  int
	StartBatch int
	MinFrame   int
	MaxFrame   int
	MinDelay   time.Duration
	MaxDelay   time.Duration
	History    int
	Hold       int
	Pack       int
	Tail       int
	Lull       time.Duration
	Shape      []Range
	Tuner      *autotune.Machine
	Window     int
	MaxWindow  int
	MaxStreams int
}

func DefaultOptions() Options {
	return Options{
		FloorBatch: 8 << 10,
		CeilBatch:  64 << 10,
		StartBatch: 32 << 10,
		MinFrame:   2 << 10,
		MaxFrame:   16 << 10,
		MinDelay:   120 * time.Microsecond,
		MaxDelay:   2 * time.Millisecond,
		History:    32,
		Hold:       4,
		Pack:       20 << 10,
		Tail:       512,
		Lull:       200 * time.Microsecond,
	}
}

type Plan struct {
	Delay  time.Duration
	Batch  int
	Frame  int
	Urgent bool
	Mode   Mode
}

type Input struct {
	Queued  int
	Urgent  int
	Streams int
	Small   int
	RTT     time.Duration
	Gap     time.Duration
	Now     time.Time
}

type Sample struct {
	Bytes   int
	Queued  int
	Urgent  int
	Streams int
	Small   int
	Frames  int
	Took    time.Duration
	Gap     time.Duration
	RTT     time.Duration
	At      time.Time
	Success bool
}

type Stat struct {
	Mode       Mode
	Batch      int
	Frame      int
	Delay      time.Duration
	Window     int
	Flushes    uint64
	Bytes      uint64
	Frames     uint64
	Stalls     uint64
	Small      uint64
	UrgentHits uint64
	RTT        time.Duration
	RTTMin     time.Duration
	RTTVar     time.Duration
	Queue      time.Duration
	Goodput    float64
	Pacer      uint64
}
