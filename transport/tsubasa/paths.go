package tsubasa

import (
	"math"
	"math/bits"
	"net"
	"net/netip"
	"time"
)

const (
	reportEvery        = 250 * time.Millisecond
	fastReportInterval = 20 * time.Millisecond
	busyFor            = 2 * time.Second
	joinDelay          = 15 * time.Millisecond
	stayDelay          = 25 * time.Millisecond
	moveDelay          = 5 * time.Millisecond
	lossCost           = float64(1500 * time.Millisecond)
)

type udpPath struct {
	heldFor netip.AddrPort // configured endpoint represented by this path, even if its flow changes ports
	greeted bool
	warmup  uint8 // large packets remaining at the initial QUIC size
	flow    [quicCIDSize]byte
	flowAt  time.Time
	budget  flowBudget
	renew   *flowRenewal
	prior   *flowTest
	choice  flowChoice
	writes  pathWriter
	id      byte
	conn    net.PacketConn
	remote  net.Addr
	pathMetrics
}

type pathMetrics struct {
	gaps                          gapWatch
	rx                            pathStats
	tx                            pathQuality
	mtu                           pathMTU
	probing                       pathProbe
	lastWrite, lastData, lastSent time.Time
	dead, mute, judged            bool
	testing                       bool
	promised                      float64
	draw                          float64
	crossed                       uint64
	probeQueued                   bool
}

func newPath(id byte, remote net.Addr, mtu int, now time.Time) *udpPath {
	p := &udpPath{id: id, remote: remote, flowAt: now}
	p.lastWrite = now
	p.tx.rate.init(mtu)
	return p
}

// Keep cumulative report counters when reusing a path number on this
// link. Only the rate and MTU hints survive a new handshake.
type pathHint struct {
	rate rateHint
	mtu  int
	rx   pathCounters
	last deliverySample
}

func (p *udpPath) hint() pathHint {
	return pathHint{rate: p.tx.retained(), mtu: p.mtu.limit, rx: p.rx.pathCounters, last: p.tx.last}
}

func (s *session) installPath(p *udpPath, now time.Time) {
	s.replacePath(p, s.paths[p.id], now, false)
}

func (s *session) replacePath(p, old *udpPath, now time.Time, moved bool) {
	bit := uint16(1) << p.id
	if old != nil {
		old.stopWriter()
		p.rx.pathCounters, p.tx.last = old.rx.pathCounters, old.tx.last
		if moved {
			if hint := old.tx.retained(); hint.bandwidth > 0 && hint.trip > 0 {
				p.tx.rate.resume = &rateResume{hint: hint}
			}
		} else {
			p.mute = s.plan != nil && (old.dead || old.mute)
			p.mtu = old.mtu
			p.mtu.requeue(now)
		}
	} else if h := s.savedPaths[p.id]; h != nil {
		p.rx.pathCounters, p.tx.last = h.rx, h.last
		s.restoreMTU(p, h.mtu)
	}
	s.savedPaths[p.id] = nil
	p.rx.reportedBytes = p.rx.bytes
	p.rx.epoch = s.epoch
	p.tx.rtt, p.tx.deviation = s.handshakeRTT, s.handshakeRTT/2
	s.beginFlow(p)
	p.probing.reportedAt = now
	s.paths[p.id] = p
	s.doubt &^= bit
	for _, q := range s.paths {
		if q != nil {
			q.tx.since[p.id] = delivery{}
		}
	}
	if s.activePaths&^bit != 0 {
		s.activePaths &^= bit
	}
	s.selectPaths()
	s.pathChanged()
}

type pathSet struct {
	activePaths                             uint16
	steady, held                            byte
	doubt, stalled                          uint16
	turn                                    uint32
	limit                                   int
	epoch, lastKeep                         time.Time
	keepEvery                               time.Duration
	handshakeRTT, controlRTT                time.Duration
	lastTraffic, restEnd, lastEval, arrived time.Time
	sent, crossed, probeAt, previousSent    uint64
	rate, load, loadRate                    float64
	wantReports                             time.Duration
}

func (s *session) pathChanged() {
	s.updateMTU()
	s.writable.wake()
	if s.plan != nil {
		s.plan.check = time.Time{}
	}
	s.reschedule()
}

func (s *session) openPaths() (mask uint16) {
	for id, p := range s.paths {
		if p != nil {
			mask |= 1 << id
		}
	}
	return
}

// Repair membership immediately on socket removal. Changing it on each
// individual report would bypass the common evaluation interval.
func (s *session) selectPaths() {
	mask := s.openPaths()
	for i, n := range s.credits {
		if n == trialCredit {
			mask &^= 1 << i
		}
	}
	s.activePaths &= mask
	if s.activePaths == 0 {
		live := mask
		for i, p := range s.paths {
			if p != nil && p.dead {
				live &^= 1 << i
			}
		}
		if live != 0 {
			mask = live
		}
		s.activePaths = mask & -mask
	}
	if s.activePaths != 0 && s.activePaths&(1<<s.steady) == 0 {
		s.steady = byte(bits.TrailingZeros16(s.activePaths))
	}
}

func (p *udpPath) delay() time.Duration {
	if !p.tx.offered && p.tx.flight() > p.tx.rate.initial() {
		return p.tx.minimum.value()
	}
	return p.tx.low.value()
}

func (p *udpPath) known() bool {
	return p.tx.measured && p.tx.normal.sent >= joinSamples
}

func (p *udpPath) less(other *udpPath) bool {
	a, b := p.tx.normal.loss(), other.tx.normal.loss()
	if a != b {
		return a < b
	}
	if p.delay() != other.delay() {
		return p.delay() < other.delay()
	}
	return p.id < other.id
}

// Compare two independent packet loss estimates. Account for sampling
// error only when the absolute improvement exceeds one percentage point.
func betterLoss(a, na, b, nb float64) bool {
	const margin = .01
	gain := b - a
	if gain <= margin {
		return false
	}
	variance := a*(1-a)/na + b*(1-b)/nb
	return gain > margin+2*math.Sqrt(variance)
}

// Compare only samples collected while both sockets existed. The fastest
// recent sample of the incumbent must be slower than the slowest challenger
// sample. Do not chase a queue created by our own startup.
func (p *udpPath) faster(other *udpPath, by time.Duration, cost float64) bool {
	q := &other.tx
	if q.offered && q.limitedUntil == 0 && !q.rate.filled && q.flight() > 0 {
		return false
	}
	a, b := p.tx.since[other.id], other.tx.since[p.id]
	gain := other.delay() - max(p.delay(), -p.tx.high.value()) - by
	return gain > 0 && a.sent >= joinSamples && b.sent >= joinSamples &&
		1-(1-a.loss())*(1-cost) <= b.loss()+max(.01, float64(gain)/lossCost)
}

func (p *udpPath) better(other *udpPath, cost float64) bool {
	a, b := p.tx.since[other.id], other.tx.since[p.id]
	if a.sent < joinSamples || b.sent < joinSamples {
		return false
	}
	loss := 1 - (1-a.loss())*(1-cost)
	return betterLoss(loss, a.sent, b.loss(), b.sent) && p.delay()-other.delay() < time.Duration((b.loss()-loss)*lossCost) ||
		p.faster(other, joinDelay, cost)
}

func (p *udpPath) joins(best *udpPath, margin float64, delay time.Duration) bool {
	d := p.tx.normal
	loss := d.loss()
	lower := loss - 1.5*math.Sqrt(loss*(1-loss)/d.sent)
	return lower <= best.tx.normal.loss()+margin && p.delay() <= best.delay()+delay
}

// The list is ordered by loss, outbound delay and finally path ID. There
// are at most 16 entries and no allocation is needed on a report.
func (s *session) choosePaths(penalty float64) uint16 {
	var sorted [maxPaths]*udpPath
	n := 0
	var live, held uint16
	for i, p := range s.paths {
		if p == nil || p.dead || p.budget.credit == trialCredit {
			continue
		}
		live |= 1 << i
		if !p.known() {
			if s.activePaths&(1<<i) != 0 && bits.OnesCount16(held) < s.limit {
				held |= 1 << i
			}
			continue
		}
		j := n
		for j > 0 && p.less(sorted[j-1]) {
			sorted[j] = sorted[j-1]
			j--
		}
		sorted[j] = p
		n++
	}
	if n == 0 {
		if live == 0 {
			return s.activePaths
		}
		if current := s.activePaths & live; current != 0 {
			return current
		}
		return live & -live
	}
	best := sorted[0]
	margin := max(.02, best.tx.normal.loss()/4)
	if s.limit == 0 {
		var active uint16
		for _, p := range sorted[:n] {
			loss, wait := margin, joinDelay
			if s.activePaths&(1<<p.id) != 0 {
				loss, wait = 2*margin, stayDelay
			}
			if p.joins(best, loss, wait) {
				active |= 1 << p.id
			}
		}
		return active
	}
	// With a limit, a new path needs evidence to evict an incumbent,
	// including what the extra load did to previous trial paths.
	var kept [maxPaths]*udpPath
	room := s.limit - bits.OnesCount16(held)
	count := 0
	for _, p := range sorted[:n] {
		if count < room && s.activePaths&(1<<p.id) != 0 {
			kept[count] = p
			count++
		}
	}
	for _, p := range sorted[:n] {
		if s.activePaths&(1<<p.id) != 0 {
			continue
		}
		if count < room {
			if count == 0 || p.joins(kept[0], margin, joinDelay) {
				kept[count] = p
				count++
			}
			continue
		}
		if !p.judged {
			continue
		}
		worst := -1
		for i, old := range kept[:count] {
			if p.faster(old, joinDelay, 0) || !old.testing && p.better(old, penalty) {
				if worst < 0 || kept[worst].tx.normal.loss() < old.tx.normal.loss() ||
					kept[worst].tx.normal.loss() == old.tx.normal.loss() && kept[worst].delay() < old.delay() {
					worst = i
				}
			}
		}
		if worst >= 0 {
			kept[worst] = p
		}
	}
	for _, p := range kept[:count] {
		held |= 1 << p.id
	}
	return held
}

func (s *session) chooseSteady(penalty float64) byte {
	if s.activePaths == 0 {
		return 0
	}
	current := s.paths[s.steady]
	if s.activePaths&(1<<s.steady) == 0 {
		current = nil
	} else if !current.known() {
		return current.id
	}
	var best *udpPath
	for i, p := range s.paths {
		if s.activePaths&(1<<i) == 0 || !p.known() {
			continue
		}
		if current != nil && (p == current || !p.judged || !p.faster(current, moveDelay, 0) && !p.better(current, penalty)) {
			continue
		}
		if best == nil || p.faster(best, moveDelay, 0) || !best.faster(p, moveDelay, 0) && p.less(best) {
			best = p
		}
	}
	if best != nil {
		return best.id
	}
	if current != nil {
		return current.id
	}
	return byte(bits.TrailingZeros16(s.activePaths))
}

func (s *session) evaluate(now time.Time) {
	if now.Sub(s.lastTraffic) >= busyFor || now.Sub(s.lastEval) < reportEvery || bits.OnesCount16(s.openPaths()) < 2 {
		return
	}
	if !s.lastEval.IsZero() {
		s.rate += (float64(s.sent-s.previousSent)/now.Sub(s.lastEval).Seconds() - s.rate) / 4
	}
	s.lastEval, s.previousSent = now, s.sent
	for _, p := range s.paths {
		if p != nil {
			p.checkDead(now)
			p.judged = p.tx.counted >= judgeSamples
		}
	}
	// Both selections use the same estimate of the cost of adding load.
	// Scale down at lower demand, and use a new measurement immediately
	// if a trial finishes during this evaluation.
	penalty := s.load
	if s.rate < s.loadRate {
		penalty = s.load * s.rate / s.loadRate
	}
	previous, steady := s.activePaths, s.steady
	s.activePaths = s.choosePaths(penalty)
	for i, p := range s.paths {
		if p == nil {
			continue
		}
		switch {
		case s.activePaths&(1<<i) == 0:
			p.testing = false
		case previous&(1<<i) == 0 && p.known():
			p.testing, p.promised = true, p.tx.normal.loss()
			p.tx.since[i] = delivery{}
		case p.testing && p.tx.since[i].sent >= judgeSamples:
			loss := p.tx.since[i].loss()
			s.load = max(0., 1-(1-loss)/max(1-p.promised, 1e-9))
			s.loadRate, p.testing = s.rate, false
			penalty = s.load
		}
	}
	s.steady = s.chooseSteady(penalty)
	if previous != s.activePaths || s.steady != steady {
		s.pathChanged()
	}
}

// The handshake confirms the primary. On a secondary, incoming traffic
// alone does not prove that the peer can receive our packets.
func (p *udpPath) canSend() bool {
	return !p.dead && !p.mute && !p.spent() && (p.id == 0 || p.tx.reported)
}

// A full queue is temporary. Only switch away from the entire lane
// after a report interval without progress. A socket that has answered
// can take over even before it has accumulated enough timing samples.
func (s *session) writablePaths(mask uint16) uint16 {
	if mask != 0 && s.paths[s.steady] != nil && s.paths[s.steady].spent() {
		var ready uint16
		for i, p := range s.paths {
			if p != nil && p.canSend() && (s.stalled|s.doubt)&(1<<i) == 0 {
				ready |= 1 << i
			}
		}
		if ready != 0 && mask&ready == 0 {
			return ready & -ready
		}
	}
	if mask&s.stalled == 0 {
		return mask
	}
	if ready := mask &^ s.stalled; ready != 0 {
		return ready
	}
	for i, p := range s.paths {
		if p != nil && p.canSend() && (s.stalled|s.doubt)&(1<<i) == 0 {
			return 1 << i
		}
	}
	return mask
}

func (s *session) datagramPaths() uint16 {
	mask := s.writablePaths(s.activePaths)
	for bitsLeft := mask; bitsLeft != 0; bitsLeft &= bitsLeft - 1 {
		id := bits.TrailingZeros16(bitsLeft)
		if p := s.paths[id]; p.full() || p.spent() {
			mask &^= 1 << id
		}
	}
	return mask
}

// Packet-mode UDP (including datagrams on streams) rotates through the
// active set. A stream has its own per-packet scheduler.
func (s *session) pickPath() *udpPath {
	mask := s.datagramPaths()
	if mask == 0 {
		return nil
	}
	if mask&(mask-1) == 0 && s.doubt == 0 {
		return s.paths[bits.TrailingZeros16(mask)]
	}
	s.turn++
	offset := int(s.turn%1024) % bits.OnesCount16(mask)
	choices := mask
	for i := 0; i < offset; i++ {
		choices &= choices - 1
	}
	if choices&^s.doubt != 0 {
		return s.paths[bits.TrailingZeros16(choices&^s.doubt)]
	}
	if mask&^s.doubt != 0 {
		return s.paths[bits.TrailingZeros16(mask&^s.doubt)]
	}
	if p := s.paths[s.held]; p != nil && !p.full() && !p.spent() && s.stalled&(1<<p.id) == 0 {
		return p
	}
	if mask&(1<<s.steady) != 0 {
		return s.paths[s.steady]
	}
	return s.paths[bits.TrailingZeros16(mask)]
}

func (s *session) streamPaths(now time.Time) (mask, doubt uint16, spread int) {
	if s.activePaths == 0 {
		return
	}
	var timed uint16
	if s.wire.caps&capShort != 0 {
		if s.server != nil && now.Sub(s.lastTraffic) >= busyFor {
			s.checkBindings(now)
		}
		doubt = s.doubt
		for i, p := range s.paths {
			if p != nil && p.tx.measured && p.budget.credit != trialCredit {
				timed |= 1 << i
				if !p.dead {
					mask |= 1 << i
				}
			}
		}
	}
	steady := s.paths[s.steady]
	if mask == 0 || bits.OnesCount16(timed) < 2 || !steady.dead && !steady.tx.measured {
		mask = 1 << steady.id
		if mask&doubt != 0 && s.paths[s.held] != nil && s.credits[s.held] != trialCredit {
			mask = 1 << s.held
		}
	}
	mask = s.writablePaths(mask)
	if mask&^doubt == 0 {
		doubt = 0
	}
	spread = s.limit
	if spread == 0 {
		spread = bits.OnesCount16(mask)
	}
	return
}
