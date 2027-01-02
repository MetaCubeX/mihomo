package sing_tun

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"time"

	"github.com/metacubex/mihomo/log"

	tun "github.com/metacubex/sing-tun"
	"github.com/metacubex/sing/common/buf"
)

const (
	icmpLoopbackTTL          = 5 * time.Second
	icmpLoopbackMaxEntries   = 1024
	icmpLoopbackWarnInterval = 10 * time.Second
	icmpLoopbackWarnMaxKeys  = 256
)

type icmpEchoMeta struct {
	source      netip.Addr
	destination netip.Addr
	ident       uint16
	seq         uint16
	payloadHash uint64
}

type icmpEchoKey struct {
	destination netip.Addr
	ident       uint16
	seq         uint16
	payloadHash uint64
}

type icmpWarnKey struct {
	source      netip.Addr
	destination netip.Addr
}

// icmpLoopbackGuard detects forwarded ICMPv4/ICMPv6 echo requests that re-enter
// the TUN interface. sing-tun/ping flips the ICMP identifier (^ident) on raw
// outbound writes; if OS routing (for example Windows WeakHostSend/Forwarding
// or misconfigured policy routing) sends that packet back into TUN, forwarding
// it again flips the identifier back and causes an unbounded packet storm.
type icmpLoopbackGuard struct {
	mu         sync.Mutex
	sent       map[icmpEchoKey]time.Time
	warned     map[icmpWarnKey]time.Time
	nowFn      func() time.Time
	onLoopback func()
}

func newICMPLoopbackGuard(onLoopback func()) *icmpLoopbackGuard {
	return &icmpLoopbackGuard{
		sent:       make(map[icmpEchoKey]time.Time),
		warned:     make(map[icmpWarnKey]time.Time),
		nowFn:      time.Now,
		onLoopback: onLoopback,
	}
}

func (g *icmpLoopbackGuard) now() time.Time {
	if g.nowFn != nil {
		return g.nowFn()
	}
	return time.Now()
}

func (g *icmpLoopbackGuard) checkAndRecord(meta icmpEchoMeta) (outKey icmpEchoKey, isLoopback bool, shouldWarn bool) {
	now := g.now()
	inKey := icmpEchoKey{
		destination: meta.destination,
		ident:       meta.ident,
		seq:         meta.seq,
		payloadHash: meta.payloadHash,
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	if sentAt, ok := g.sent[inKey]; ok && now.Sub(sentAt) <= icmpLoopbackTTL {
		warnKey := icmpWarnKey{
			source:      meta.source,
			destination: meta.destination,
		}
		if lastWarn, ok := g.warned[warnKey]; !ok || now.Sub(lastWarn) >= icmpLoopbackWarnInterval {
			if len(g.warned) >= icmpLoopbackWarnMaxKeys {
				for k, ts := range g.warned {
					if now.Sub(ts) >= icmpLoopbackWarnInterval {
						delete(g.warned, k)
					}
				}
				if len(g.warned) >= icmpLoopbackWarnMaxKeys {
					g.warned = make(map[icmpWarnKey]time.Time)
				}
			}
			g.warned[warnKey] = now
			shouldWarn = true
		}
		return icmpEchoKey{}, true, shouldWarn
	}

	if len(g.sent) >= icmpLoopbackMaxEntries {
		var (
			oldestKey icmpEchoKey
			oldestAt  time.Time
			hasOldest bool
		)
		for k, ts := range g.sent {
			if now.Sub(ts) > icmpLoopbackTTL {
				delete(g.sent, k)
			} else if !hasOldest || ts.Before(oldestAt) {
				oldestKey = k
				oldestAt = ts
				hasOldest = true
			}
		}
		if len(g.sent) >= icmpLoopbackMaxEntries && hasOldest {
			delete(g.sent, oldestKey)
		}
	}

	outKey = icmpEchoKey{
		destination: meta.destination,
		ident:       ^meta.ident,
		seq:         meta.seq,
		payloadHash: meta.payloadHash,
	}
	g.sent[outKey] = now
	return outKey, false, false
}

func (g *icmpLoopbackGuard) forget(key icmpEchoKey) {
	g.mu.Lock()
	delete(g.sent, key)
	g.mu.Unlock()
}

type icmpLoopbackDestination struct {
	inner tun.DirectRouteDestination
	guard *icmpLoopbackGuard
}

func (d *icmpLoopbackDestination) WritePacket(packet *buf.Buffer) error {
	if d.guard == nil {
		return d.inner.WritePacket(packet)
	}
	meta, ok := parseICMPEchoRequest(packet.Bytes())
	if !ok {
		return d.inner.WritePacket(packet)
	}
	outKey, isLoopback, shouldWarn := d.guard.checkAndRecord(meta)
	if isLoopback {
		packet.Release()
		if shouldWarn {
			log.Warnln("[ICMP] reject loopback echo request %s --> %s (id=%d seq=%d)", meta.source, meta.destination, meta.ident, meta.seq)
		}
		if d.guard.onLoopback != nil {
			d.guard.onLoopback()
		}
		return nil
	}
	err := d.inner.WritePacket(packet)
	if err != nil {
		d.guard.forget(outKey)
	}
	return err
}

func (d *icmpLoopbackDestination) Close() error {
	return d.inner.Close()
}

func (d *icmpLoopbackDestination) IsClosed() bool {
	return d.inner.IsClosed()
}

func parseICMPEchoRequest(packet []byte) (icmpEchoMeta, bool) {
	if len(packet) == 0 {
		return icmpEchoMeta{}, false
	}
	switch packet[0] >> 4 {
	case 4:
		if len(packet) < 20 {
			return icmpEchoMeta{}, false
		}
		ihl := int(packet[0]&0x0f) * 4
		totalLen := int(binary.BigEndian.Uint16(packet[2:4]))
		if ihl < 20 || totalLen < ihl+8 || totalLen > len(packet) {
			return icmpEchoMeta{}, false
		}
		if packet[9] != 1 { // ICMPv4
			return icmpEchoMeta{}, false
		}
		icmp := packet[ihl:totalLen]
		if icmp[0] != 8 || icmp[1] != 0 { // Echo Request
			return icmpEchoMeta{}, false
		}
		var src, dst [4]byte
		copy(src[:], packet[12:16])
		copy(dst[:], packet[16:20])
		return icmpEchoMeta{
			source:      netip.AddrFrom4(src),
			destination: netip.AddrFrom4(dst),
			ident:       binary.BigEndian.Uint16(icmp[4:6]),
			seq:         binary.BigEndian.Uint16(icmp[6:8]),
			payloadHash: fnv64a(icmp[8:]),
		}, true
	case 6:
		if len(packet) < 48 {
			return icmpEchoMeta{}, false
		}
		payloadLen := int(binary.BigEndian.Uint16(packet[4:6]))
		if payloadLen < 8 || 40+payloadLen > len(packet) {
			return icmpEchoMeta{}, false
		}
		if packet[6] != 58 { // ICMPv6
			return icmpEchoMeta{}, false
		}
		icmp := packet[40 : 40+payloadLen]
		if icmp[0] != 128 || icmp[1] != 0 { // Echo Request
			return icmpEchoMeta{}, false
		}
		var src, dst [16]byte
		copy(src[:], packet[8:24])
		copy(dst[:], packet[24:40])
		return icmpEchoMeta{
			source:      netip.AddrFrom16(src),
			destination: netip.AddrFrom16(dst),
			ident:       binary.BigEndian.Uint16(icmp[4:6]),
			seq:         binary.BigEndian.Uint16(icmp[6:8]),
			payloadHash: fnv64a(icmp[8:]),
		}, true
	default:
		return icmpEchoMeta{}, false
	}
}

func fnv64a(data []byte) uint64 {
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	var h uint64 = offset64
	for _, b := range data {
		h ^= uint64(b)
		h *= prime64
	}
	return h
}
