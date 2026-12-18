package nakis

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/metacubex/mihomo/transport/nakis/internal/autotune"
	"github.com/metacubex/mihomo/transport/nakis/internal/nmux"
	"github.com/metacubex/mihomo/transport/nakis/internal/scheduler"
)

const (
	DefaultMaxCarriers      = 32
	DefaultMaxStreamsClient = 128
	DefaultMaxStreamsServer = 1024
	DefaultWindow           = 256 << 10
	DefaultMaxWindow        = 8 << 20
	DefaultSendPackClient   = 20 << 10
	DefaultSendPackServer   = 32 << 10
	DefaultSendTail         = 512

	handshakeTimeout  = 10 * time.Second
	writeTimeout      = 5 * time.Second
	keepaliveInterval = 15 * time.Second
	halfCloseTimeout  = 120 * time.Second
	maxConnsDefault   = 4096
	handshakeSlots    = 128
	shutdownTimeout   = 20 * time.Second
	shutdownGrace     = 200 * time.Millisecond
	uotIdle           = 300 * time.Second
	uotStreamCost     = 256 << 10
	uotBudget         = 64 << 20
	streamMemBudget   = 512 << 20
)

func clamp(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func clampStreamConfig(maxStreams, window, maxWindow, sendPack, sendTail int) (int, int, int, int, int) {
	maxStreams = clamp(maxStreams, 1, 8192)
	window = clamp(window, 16<<10, 256<<20)
	maxWindow = clamp(maxWindow, window, 256<<20)
	sendPack = clamp(sendPack, 1024, 65535)
	sendTail = clamp(sendTail, 0, sendPack-1)
	return maxStreams, window, maxWindow, sendPack, sendTail
}

func ParseShape(text string) ([][2]int, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return nil, nil
	}
	var out [][2]int
	if strings.HasPrefix(text, "[") {
		if err := json.Unmarshal([]byte(text), &out); err != nil {
			return nil, err
		}
	} else {
		for _, item := range strings.Split(text, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			lo, hi, ok := strings.Cut(item, "-")
			if !ok {
				return nil, fmt.Errorf("shape-up range %q wants lo-hi", item)
			}
			a, err := strconv.Atoi(strings.TrimSpace(lo))
			if err != nil {
				return nil, err
			}
			b, err := strconv.Atoi(strings.TrimSpace(hi))
			if err != nil {
				return nil, err
			}
			out = append(out, [2]int{a, b})
		}
	}
	if err := checkShape(out); err != nil {
		return nil, err
	}
	return out, nil
}

func checkShape(plan [][2]int) error {
	if len(plan) > 8 {
		return errors.New("shape_up supports at most 8 ranges")
	}
	for _, r := range plan {
		if r[0] < 1 || r[1] < r[0] || r[1] > 16382 {
			return errors.New("shape_up range invalid")
		}
	}
	return nil
}

func buildMuxOptions(up bool, maxStreams, window, maxWindow, sendPack, sendTail int, shapeUp [][2]int, tuner *autotune.Machine) nmux.Options {
	o := scheduler.DefaultOptions()
	base := sendPack
	if base <= 0 {
		if up {
			base = DefaultSendPackClient
		} else {
			base = DefaultSendPackServer
		}
	}
	base = clamp(base, 1024, 65535)
	floor := base / 8
	if floor < 1024 {
		floor = 1024
	}
	frameMax := clamp(base/2, 1024, 16<<10)
	frameMin := clamp(frameMax/8, 512, 2048)
	if frameMin > frameMax {
		frameMin = frameMax
	}
	o.FloorBatch = floor
	o.CeilBatch = base
	o.StartBatch = clamp(base*3/4, floor, base)
	o.MinFrame = frameMin
	o.MaxFrame = frameMax
	o.Pack = base
	if sendTail > 0 {
		o.Tail = sendTail
	}
	o.Window = window
	o.MaxWindow = maxWindow
	o.MaxStreams = maxStreams
	o.Tuner = tuner
	if len(shapeUp) > 0 {
		o.Shape = scheduler.ShapeFromPairs(shapeUp)
	} else {
		o.Shape = scheduler.DefaultShape(up)
	}
	return nmux.Options{
		Pacer:            o,
		WriteTimeout:     writeTimeout,
		InitialWindow:    window,
		MaxWindow:        maxWindow,
		TickMin:          3 * time.Second,
		ProbeAfter:       keepaliveInterval,
		SilentPing:       2 * keepaliveInterval,
		PongTimeout:      4 * time.Second,
		HalfCloseTimeout: halfCloseTimeout,
	}
}

func boundsFor(maxStreams, window, maxWindow, sendPack int) autotune.Bounds {
	return autotune.BoundsFor(sendPack, window, maxWindow, maxStreams)
}

type authConn struct {
	net.Conn
	r interface{ Read([]byte) (int, error) }
}

func (a *authConn) Read(p []byte) (int, error) { return a.r.Read(p) }

type uotAddr struct {
	host string
	port uint16
}

func (a uotAddr) Network() string { return "udp" }
func (a uotAddr) String() string  { return net.JoinHostPort(a.host, strconv.Itoa(int(a.port))) }

func addrOf(host string, port uint16) net.Addr {
	if ip, err := netip.ParseAddr(host); err == nil {
		return &net.UDPAddr{IP: net.IP(ip.AsSlice()), Port: int(port)}
	}
	return uotAddr{host: host, port: port}
}

func hostPortOf(addr net.Addr) (string, uint16, error) {
	if addr == nil {
		return "", 0, errors.New("nakis: nil udp address")
	}
	if ua, ok := addr.(*net.UDPAddr); ok {
		return ua.IP.String(), uint16(ua.Port), nil
	}
	host, portStr, err := net.SplitHostPort(addr.String())
	if err != nil {
		return "", 0, err
	}
	port, err := strconv.ParseUint(strings.TrimSpace(portStr), 10, 16)
	if err != nil {
		return "", 0, err
	}
	return host, uint16(port), nil
}

type dohLookupFunc func(context.Context, string) ([]net.IPAddr, error)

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
