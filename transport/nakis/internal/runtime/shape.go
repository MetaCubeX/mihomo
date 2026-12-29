package runtime

import (
	"context"
	"net"
	"time"

	"github.com/metacubex/mihomo/transport/nakis/internal/autotune"
	"github.com/metacubex/mihomo/transport/nakis/internal/config"
	"github.com/metacubex/mihomo/transport/nakis/internal/doh"
	"github.com/metacubex/mihomo/transport/nakis/internal/nmux"
	"github.com/metacubex/mihomo/transport/nakis/internal/scheduler"
)

const (
	dialTimeoutDefault      = 8 * time.Second
	handshakeTimeoutDefault = 10 * time.Second
	poolLoDefault           = 2
	poolHiDefault           = 32
	poolMaxAgeDefault       = 45 * time.Second
	poolWarmIdle            = 1
	maxStreamsDefault       = 128
	keepaliveDefault        = 15 * time.Second
	halfCloseDefault        = 120 * time.Second
	serverDialTimeout       = 5 * time.Second
	shutdownTimeoutDefault  = 20 * time.Second
	shutdownGrace           = 200 * time.Millisecond
	maxConnsDefault         = 4096
	serverMaxStreams        = 1024
	udpIdleDefault          = 300 * time.Second
	handshakeSlotLimit      = 128
	serverHandshakeTimeout  = 10 * time.Second
	writeTimeoutDefault     = 30 * time.Second
	acquireTimeoutDefault   = 10 * time.Second
)

func buildMuxOptions(up bool, maxStreams, window, maxWindow, sendPack, sendTail int, shapeUp [][2]int, tuner *autotune.Tuner) nmux.Tune {
	base := sendPack
	if base <= 0 {
		if up {
			base = 20 << 10
		} else {
			base = 32 << 10
		}
	}
	base = clampInt(base, 1024, 65535)
	lim := autotune.LimitsFor(base, window, maxWindow, maxStreams)
	o := scheduler.HomeTune()
	o.FloorBatch = lim.BatchMin
	o.CeilBatch = lim.BatchMax
	o.StartBatch = clampInt(base*3/4, lim.BatchMin, base)
	o.MinFrame = lim.FrameMin
	o.MaxFrame = lim.FrameMax
	o.MinDelay = lim.DelayMin
	o.MaxDelay = lim.DelayMax
	o.Pack = base
	o.Tail = sendTail
	o.Window = window
	o.MaxWindow = maxWindow
	o.MaxStreams = maxStreams
	o.Tuner = tuner
	if len(shapeUp) > 0 {
		o.Shape = scheduler.ShapeFromPairs(shapeUp)
	} else {
		o.Shape = scheduler.DefaultShape(up)
	}
	return nmux.Tune{
		Pacer:            o,
		WriteTimeout:     writeTimeoutDefault,
		InitialWindow:    window,
		MaxWindow:        maxWindow,
		TickMin:          3 * time.Second,
		ProbeAfter:       keepaliveDefault,
		SilentPing:       2 * keepaliveDefault,
		PongTimeout:      10 * time.Second,
		HalfCloseTimeout: halfCloseDefault,
	}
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

func clientMuxOptions(cfg config.Client, tuner *autotune.Tuner) nmux.Tune {
	return buildMuxOptions(true, cfg.MaxStreams, cfg.Window, cfg.MaxWindow, cfg.SendPack, cfg.SendTail, cfg.ShapeUp, tuner)
}

func serverMuxOptions(cfg config.Server, tuner *autotune.Tuner) nmux.Tune {
	return buildMuxOptions(false, cfg.MaxStreams, cfg.Window, cfg.MaxWindow, cfg.SendPack, cfg.SendTail, cfg.ShapeUp, tuner)
}

func dohLookup(r *doh.Cloud) func(context.Context, string) ([]net.IPAddr, error) {
	return func(ctx context.Context, host string) ([]net.IPAddr, error) {
		addrs, err := r.Lookup(ctx, host)
		if err != nil {
			return nil, err
		}
		out := make([]net.IPAddr, 0, len(addrs))
		for _, a := range addrs {
			out = append(out, net.IPAddr{IP: net.IP(a.AsSlice())})
		}
		return out, nil
	}
}
