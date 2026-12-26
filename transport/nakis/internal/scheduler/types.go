package scheduler

import (
	"time"

	"github.com/metacubex/mihomo/transport/nakis/internal/autotune"
)

type Mood uint8

const (
	MoodCalm Mood = iota
	MoodChatty
	MoodMixed
	MoodBulk
	MoodTight
)

func (m Mood) String() string {
	switch m {
	case MoodCalm:
		return "calm"
	case MoodChatty:
		return "interactive"
	case MoodMixed:
		return "mixed"
	case MoodBulk:
		return "bulk"
	case MoodTight:
		return "constrained"
	}
	return "?"
}

type Tune struct {
	FloorBatch int
	CeilBatch  int
	StartBatch int
	MinFrame   int
	MaxFrame   int
	MinDelay   time.Duration
	MaxDelay   time.Duration
	Pack       int
	Tail       int
	Lull       time.Duration
	Shape      []Range
	Tuner      *autotune.Tuner
	Window     int
	MaxWindow  int
	MaxStreams int
}

func HomeTune() Tune {
	return Tune{
		FloorBatch: 8 << 10,
		CeilBatch:  64 << 10,
		StartBatch: 32 << 10,
		MinFrame:   2 << 10,
		MaxFrame:   16 << 10,
		MinDelay:   120 * time.Microsecond,
		MaxDelay:   2 * time.Millisecond,
		Pack:       20 << 10,
		Tail:       512,
		Lull:       200 * time.Microsecond,
	}
}

type Idea struct {
	Delay  time.Duration
	Batch  int
	Frame  int
	Urgent bool
	Mood   Mood
}

type Ask struct {
	Queued  int
	Urgent  int
	Streams int
	Small   int
	RTT     time.Duration
	Gap     time.Duration
	Now     time.Time
}

type Whiff struct {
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

type Tally struct {
	Mood       Mood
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
}
