package tsubasa

import (
	"sort"
	"time"
)

func (g *outputStripe) giveUp() {
	g.optional, g.target, g.poke = true, 0, 0
}

func (g *outputStripe) settled() bool {
	if !g.closed || g.flight > 0 {
		return false
	}
	return g.missing() == 0 || g.optional && len(g.flying) == 0 && g.target == 0 && g.poke == 0
}

func (t *sender) supply(g *outputStripe, target float64) {
	if t.disableTailRepair || g.done || g.received >= len(g.sources) {
		return
	}
	g.target, g.ahead = max(g.target, target), true
	t.queueRepair(g)
}

// Keep the send order separate from the packet-number order used for ACKs.
// An unselected stripe must retain its target until its turn comes.
func (t *sender) queueRepair(g *outputStripe) {
	if g.queued {
		return
	}
	g.queued = true
	q := t.repairQueue
	i := sort.Search(len(q), func(i int) bool {
		if q[i].brief != g.brief {
			return g.brief
		}
		if q[i].urgent() != g.urgent() {
			return g.urgent()
		}
		return q[i].first > g.first
	})
	q = append(q, nil)
	copy(q[i+1:], q[i:])
	q[i] = g
	t.repairQueue = q
}

func (t *sender) pruneRepairs() {
	q := t.repairQueue[:0]
	for _, g := range t.repairQueue {
		if !g.done {
			q = append(q, g)
		}
	}
	for i := len(q); i < len(t.repairQueue); i++ {
		t.repairQueue[i] = nil
	}
	t.repairQueue = q
}

func (m *mux) canSendWhole(l *lane) bool {
	size := m.packetSize()
	return l.losses.rate > .005 && l.tx.passed >= size*15/16 && m.wire.caps&capShort != 0 &&
		(l.tx.drops == 0 || size+m.streamOverhead() < l.tx.drops)
}

// A whole-packet symbol saves a second repair. Fall back to half-packet
// symbols if the MTU shrinks or two probe timeouts suggest a size limit.
func (m *mux) fitsWhole(g *outputStripe) bool {
	head := m.tx.headSize(m.tx.number + 1)
	size := g.longest + head + 11
	if m.tx.backoff >= 2 || size > m.packetSize() {
		return false
	}
	for _, l := range m.lanes {
		if l != nil && l.tx.drops != 0 && size+m.streamOverhead() >= l.tx.drops {
			return false
		}
	}
	return true
}

func (m *mux) prepareRepair(g *outputStripe) {
	if g.whole && !g.brief && !m.fitsWhole(g) {
		g.whole = false
		g.repairs = 0
		g.flying = nil
	}
}

func (m *mux) review(g *outputStripe, now time.Time) {
	missing := g.missing()
	if g.done || g.optional || missing == 0 {
		return
	}
	m.closeStripe(g, now, false)
	need := g.cost()*missing - g.repairs
	if need <= 0 {
		if len(g.flying) == 0 && g.flight == 0 && g.target == 0 && g.poke == 0 {
			// Enough equations have arrived but the peer has not decoded
			// them yet. One more independent equation also elicits a tally.
			g.poke = 1
			m.tx.queueRepair(g)
		}
		return
	}
	conf := g.confidence()
	if g.target < conf && atLeast(len(g.flying), need, 1-m.lossFor(g.on, false, false)) < 1-conf {
		g.target = conf
		m.tx.queueRepair(g)
	}
}

func (m *mux) wantsRepair(g *outputStripe) bool {
	if g.done || g.received >= len(g.sources) || g.poke == 0 && g.target == 0 {
		return false
	}
	if g.brief && g.whole && g.longest+2*repairHeader > m.packetSize() {
		g.giveUp()
		return false
	}
	m.prepareRepair(g)
	if g.poke > 0 {
		return true
	}
	repairs := len(g.flying)
	cost := g.cost()
	if repairs < 2*cost*len(g.sources)+8 {
		srcs := 0
		if g.ahead {
			srcs = g.flight
		}
		p := m.lossFor(g.on, g.tail || g.size <= smallStripe, g.target >= tailChance)
		if g.burst && g.target >= tailChance {
			p = max(p, min(g.on.burst.worst(), repairLossCap))
		}
		if r := &g.on.tx.rate; g.target < repairChance && r.lossKnown {
			p = min(p, r.lowLoss)
		}
		need := cost*g.missing() - g.repairs
		odds := &m.tx.odds
		var chance float64
		if g.brief {
			p = max(p, min(g.on.losses.history.loss(), repairLossCap))
			next := max(p, min(m.tx.progress.again, repairLossCap))
			chance = odds.covered(next, cost, need, srcs, repairs)
			if need <= 0 && next > 0 {
				chance = 1 - p/next*(1-odds.covered(next, cost, 0, srcs, repairs))
			}
		} else {
			chance = odds.covered(p, cost, need, srcs, repairs)
		}
		if chance < g.target {
			return true
		}
	}
	g.target, g.ahead = 0, false
	return false
}

func (m *mux) repairFor(l *lane) *outputStripe {
	t := &m.tx
	for i := 0; i < len(t.repairQueue); {
		g := t.repairQueue[i]
		if l != nil && g.on != l && m.lanes[g.on.id] == g.on {
			i++
			continue
		}
		if m.wantsRepair(g) {
			return g
		}
		g.queued = false
		t.behindTail = t.behindTail || g.tail
		q := t.repairQueue
		copy(q[i:], q[i+1:])
		q[len(q)-1] = nil
		t.repairQueue = q[:len(q)-1]
		if g.settled() {
			m.reschedule()
		}
	}
	return nil
}

func (m *mux) probeRepair(now time.Time) *outputStripe {
	for _, g := range m.tx.pending {
		if g.done || g.optional || g.received == len(g.sources) {
			continue
		}
		m.closeStripe(g, now, false)
		m.prepareRepair(g)
		if g.poke == 0 {
			cost := g.cost()
			g.poke = 2 * cost
			conf := g.confidence()
			p := m.lossFor(g.on, true, conf >= tailChance)
			for g.poke < 16 && atLeast(g.poke, cost, 1-p) < conf {
				g.poke++
			}
		}
		m.tx.queueRepair(g)
		return g
	}
	return nil
}

func (m *mux) repairPacket(dst []byte, g *outputStripe, l *lane, ride bool) []byte {
	if g.poke > 0 {
		g.poke--
	}
	packets := g.sources
	if !g.whole {
		packets = halves(packets)
	}
	index := g.parity
	seed := repairSeed(0, index)
	symbol := encodeRepair(packets, seed, false)
	g.parity++

	b := m.tx.header(dst)
	back, span := m.tx.number-g.first, g.last-g.first
	count := len(g.sources)
	brief := g.brief || g.priority
	if m.wire.caps&capShort != 0 && !ride && back < 1<<24 && index < 1<<16 {
		kind := byte(streamLastRepair)
		if g.whole {
			kind |= repairWhole
		}
		if brief {
			kind |= lastBrief
		}
		b = append24(append(b, kind), uint32(back))
		b = be.AppendUint16(b, uint16(span))
		b = be.AppendUint16(append(b, byte(count-1)), uint16(index))
	} else {
		kind := byte(streamRepair)
		if brief {
			kind = streamFastRepair
			count *= 2
			if g.whole {
				count |= repairWhole
			}
		} else if g.whole {
			kind = streamFullRepair
		}
		b = appendInts(append(b, kind), g.first, span, uint64(count))
		b = be.AppendUint32(b, seed)
		b = appendInts(b, uint64(len(symbol)))
	}
	b = append(b, symbol...)
	g.flying = append(g.flying, repairFlight{m.tx.number, l.id, len(b)})
	return b
}
