package mux

import "time"

const (
	defaultWindow     = 256 << 10
	defaultMaxWindow  = 16 << 20
	defaultBatch      = 64 << 10
	defaultDgramQueue = 64 << 10
	defaultAccept     = 256
	defaultDgramBack  = 128
	defaultTick       = 10 * time.Second
	defaultProbe      = 10 * time.Second
	defaultSilent     = 2 * time.Minute
	defaultPong       = 30 * time.Second
	defaultRetire     = time.Minute
)

type Config struct {
	InitialWindow int
	MaxWindow     int
	BatchSize     int
	DgramQueue    int
	AcceptBacklog int
	DgramBacklog  int
	TickMin       time.Duration
	ProbeAfter    time.Duration
	SilentPing    time.Duration
	PongTimeout   time.Duration
	RetireAfter   time.Duration
}

func (c Config) repair() Config {
	if c.InitialWindow < 16<<10 {
		c.InitialWindow = defaultWindow
	}
	if c.MaxWindow < c.InitialWindow {
		c.MaxWindow = maxInt(defaultMaxWindow, c.InitialWindow)
	}
	if c.BatchSize < 4<<10 {
		c.BatchSize = defaultBatch
	}
	if c.DgramQueue < 4<<10 {
		c.DgramQueue = defaultDgramQueue
	}
	if c.AcceptBacklog < 1 {
		c.AcceptBacklog = defaultAccept
	}
	if c.DgramBacklog < 1 {
		c.DgramBacklog = defaultDgramBack
	}
	if c.TickMin <= 0 {
		c.TickMin = defaultTick
	}
	if c.ProbeAfter <= 0 {
		c.ProbeAfter = defaultProbe
	}
	if c.SilentPing <= 0 {
		c.SilentPing = defaultSilent
	}
	if c.PongTimeout <= 0 {
		c.PongTimeout = defaultPong
	}
	if c.RetireAfter <= 0 {
		c.RetireAfter = defaultRetire
	}
	return c
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func maxDur(a, b time.Duration) time.Duration {
	if a > b {
		return a
	}
	return b
}
