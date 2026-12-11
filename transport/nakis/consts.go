package nakis

import "time"

const (
	FrameCap   = BufMax - 2
	PackCap    = FrameCap - 1
	ShapeCap   = 16382
	ShapeSlots = 8
)

const (
	SpawnCap    = 16
	RaceStep    = 50 * time.Millisecond
	ClientDrain = 500 * time.Millisecond
	MaxDrain    = 5 * time.Second
	ServerDrain = 5 * time.Second
)

const (
	uotHost  = "udp.nakis.arpa"
	nudpHost = "nudp.nakis.arpa"
)
