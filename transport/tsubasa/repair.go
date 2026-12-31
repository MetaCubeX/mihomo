package tsubasa

import (
	"sort"
	"time"

	"golang.org/x/exp/slices"
)

func (g *outputStripe) giveUp() {
	g.optional, g.target, g.poke = true, 0, 0
	g.ready = nil
}

func (g *outputStripe) settled() bool {
	if !g.closed || g.flight > 0 {
		return false
	}
	return g.missing() == 0 || g.optional && len(g.flying) == 0 && g.target == 0 && g.poke == 0
}

func (t *sender) supply(g *outputStripe, target float64) {
	if t.disableTailRepair || g.done || g.received >= len(g.sources) || g.on != nil && g.on.budget.credit != 0 {
		return
	}
	g.target, g.ahead = max(g.target, target), true
	t.queueRepair(g)
}

// A datagram repair goes before a latency-sensitive stream, then bulk
// repairs follow. The first packet number orders stripes within a class.
func (g *outputStripe) repairClass() int {
	switch {
	case g.brief:
		return 0
	case g.urgent():
		return 1
	default:
		return 2
	}
}

func (t *sender) queueRepair(g *outputStripe) {
	if !g.queued {
		q, class := t.repairQueue, g.repairClass()
		i := sort.Search(len(q), func(i int) bool {
			c := q[i].repairClass()
			return c > class || c == class && q[i].first > g.first
		})
		t.repairQueue = slices.Insert(q, i, g)
		g.queued = true
	}
}

func (t *sender) pruneRepairs() {
	t.repairQueue = slices.DeleteFunc(t.repairQueue, func(g *outputStripe) bool { return g.done })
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
		g.ready = nil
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
	if m.needsRepair(g, 0) {
		return true
	}
	g.target, g.ahead = 0, false
	return false
}

// Count only the repairs already allowed by the current loss estimate.
func (m *mux) needsRepair(g *outputStripe, extra int) bool {
	if g.poke > extra {
		return true
	}
	repairs := len(g.flying) + extra
	cost := g.cost()
	if g.target > 0 && repairs < 2*cost*len(g.sources)+8 {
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
		return chance < g.target
	}
	return false
}

// Only inspect the prefix up to the first usable repair. Keep other
// lanes' work in order and close holes in the queue with one suffix move.
func (m *mux) repairFor(l *lane) *outputStripe {
	t := &m.tx
	q := t.repairQueue
	keep, end := 0, len(q)
	var selected *outputStripe
	for i, g := range q {
		if l != nil && l != g.on && g.on == m.lanes[g.on.id] {
			q[keep] = g
			keep++
			continue
		}
		if m.wantsRepair(g) {
			end, selected = i, g
			break
		}
		g.queued = false
		t.behindTail = t.behindTail || g.tail
		if g.settled() {
			m.reschedule()
		}
	}
	t.repairQueue = slices.Delete(q, keep, end)
	return selected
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
	index := g.parity
	width := g.symbolSize()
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
		b = be.AppendUint32(b, repairSeed(0, index))
		b = appendInts(b, uint64(width))
	}
	b = m.appendRepairSymbol(b, g, width)
	if g.poke > 0 {
		g.poke--
	}
	g.parity++
	g.flying = append(g.flying, repairFlight{m.tx.number, l.id, len(b)})
	return b
}

// Precompute only the symbols due now. The sender still checks each
// packet against the latest ACKs, path MTU and congestion window.
func (m *mux) appendRepairSymbol(b []byte, g *outputStripe, width int) []byte {
	if len(g.ready) == 0 {
		src := g.sources
		if !g.whole {
			src = m.tx.fec.symbols(src, len(src), false)
			defer clearSymbols(src)
		}
		if g.parity < repairBatchLimit && g.parity%repairBatchStep == 0 && len(src) >= minBatchColumns {
			count := 1
			for count < batchCapacity(g.parity) && m.needsRepair(g, count) {
				count++
			}
			if count > 1 {
				g.ready = m.tx.fec.encodeBatch(m.tx.repairBuf, src, g.parity, count, width, 0)
				if g.ready != nil {
					m.tx.repairBuf = nil
					g.readyAt = 0
				}
			}
		}
		if len(g.ready) == 0 {
			start := len(b)
			b = append(b, make([]byte, width)...)
			m.tx.fec.encodeSingle(b[start:], src, g.parity)
			return b
		}
	}
	// Other stripes can send between these repairs. Return the buffer
	// only after copying the last symbol into its own packet.
	b = append(b, g.ready[g.readyAt:g.readyAt+width]...)
	g.readyAt += width
	if g.readyAt == len(g.ready) {
		m.tx.repairBuf, g.ready = g.ready[:0], nil
	}
	return b
}
