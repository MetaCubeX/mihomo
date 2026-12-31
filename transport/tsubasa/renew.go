package tsubasa

import (
	"context"
	"errors"
	"math"
	"net/netip"
	"time"

	"github.com/metacubex/mihomo/common/contextutils"
	"github.com/metacubex/randv2"
)

const (
	flowSpacing   = 30 * time.Millisecond
	flowDoubt     = 300 * time.Millisecond
	flowQuestions = 3
	maxStandby    = 5
)

// A spare has completed the returning handshake but has not sent anything
// under the session keys. Only the session loop can give it a packet number.
type spareFlow struct {
	dialedSocket
	id     [quicCIDSize]byte
	choice flowChoice
}

type flowRenewal struct {
	ctx              context.Context
	cancel           context.CancelFunc
	targets          []netip.AddrPort
	ready            []spareFlow
	opening, attempt int
	next             time.Time
	backoff          time.Duration
	test             *flowTest
}

// Keep the current destination in the race. Additional ports belong to
// the server IP, even when the current flow uses a forwarding address.
func (p *pathPlan) newFlowRenewal(at netip.AddrPort) *flowRenewal {
	ctx, cancel := context.WithCancel(p.ctx)
	r := &flowRenewal{ctx: ctx, cancel: cancel, targets: []netip.AddrPort{at}}
	for _, port := range p.peer.config.Ports {
		if target := netip.AddrPortFrom(p.server.Addr(), port); target != at {
			r.targets = append(r.targets, target)
		}
	}
	return r
}

// Check the last probes on the old flow against the first receipt bitmap
// on the new one. If either flow crossed the outage, do not blame the name.
type flowTest struct {
	at                     time.Time
	old                    flowChoice
	sent                   []uint64
	incoming, acknowledged uint64
	settled                bool
}

func (s *session) canRenewFlows() bool {
	return s.plan != nil && s.plan.peer != nil && !s.config.DisableRenewFlows &&
		s.wire.mode == quic && s.wire.peerCaps&capBack != 0
}

func (s *session) stopPlan() {
	s.plan.cancel()
	for _, p := range s.paths {
		if p != nil {
			s.cancelRenewal(p)
		}
	}
}

func (s *session) cancelRenewal(p *udpPath) {
	r := p.renew
	if r == nil {
		return
	}
	p.renew = nil
	r.cancel()
	if len(r.ready) != 0 {
		s.workers.Add(1)
		go func() {
			defer s.workers.Done()
			for _, f := range r.ready {
				_ = f.Close()
			}
		}()
	}
}

// Only application packets that call for an immediate response count.
// Packets sent together provide a single observation, regardless of how
// many a batch contains. Older flows use the regular question timer.
func (s *session) flowDoubtAt(p *udpPath) time.Time {
	if r := p.renew; r != nil && r.test != nil {
		// A newer report cancels the test. Its own questions must not
		// keep postponing the decision.
		return r.test.at
	}
	a := &p.probing
	if a.asked >= max(a.doubt, 2) && !a.waiting.IsZero() {
		return later(a.deadline(), a.waiting.Add(flowDoubt))
	}
	q := &p.tx
	if q.oldest == 0 || p.carried() >= youngFlowPackets {
		return time.Time{}
	}
	out, in := s.directions(p)
	need := max(2, questions(out, in, 1e-2))
	from := max(q.oldest-1, p.budget.first)
	from = max(from, q.next-min(q.next, uint64(len(q.records))))
	var first, last time.Time
	for n := from; n < q.next; n++ {
		r := q.record(n)
		if r == nil || !r.stream {
			continue
		}
		at := s.epoch.Add(r.at)
		if at.Sub(last) < 5*time.Millisecond {
			continue
		}
		if first.IsZero() {
			first = at
		}
		last = at
		if need--; need == 0 {
			return later(first.Add(flowDoubt), later(last, q.heard).Add(s.answerWait(p)+25*time.Millisecond))
		}
	}
	return time.Time{}
}

func (s *session) testFlow(p *udpPath, now time.Time) *flowTest {
	t := &flowTest{at: now, old: p.choice}
	for i := 0; i < flowQuestions && !p.full(); i++ {
		s.queueFrame(p, outboundFrame{data: []byte{frameKeepalive | flagWantReport}, filler: true, witness: true})
	}
	return t
}

func (s *session) confirmFlow(p *udpPath, number uint64, receipt []byte) {
	t := p.prior
	if number-p.budget.first >= reportBitmapBits/2 {
		p.prior = nil
		return
	}
	if len(receipt) < reportBitmapSize || be.Uint64(receipt)&1 == 0 {
		return
	}
	p.prior = nil
	for _, n := range t.sent {
		age := number - n
		if age >= reportBitmapBits || be.Uint64(receipt[age/64*8:])&(1<<(age%64)) != 0 {
			return
		}
	}
	var delivered uint64
	if t.settled {
		delivered = t.incoming + p.budget.acknowledged - min(t.acknowledged, p.budget.acknowledged)
	}
	cache := &s.plan.peer.owner.lookCache
	cache.recordFlow(t.old, delivered, false, t.at)
	// The replacement was selected before the previous flow's final
	// count was known. Apply what we just learned without another dial.
	site := s.plan.flowSite(s.wire, p.id, 0)
	s.plan.peer.planFlow(&p.choice, site, p.id != 0, "", "")
	s.reschedule()
}

func (p *pathPlan) openSpare(ctx context.Context, w *wire, id byte, target netip.AddrPort, offset int, previous, avoid string) (spareFlow, error) {
	conn, err := p.dialTarget(ctx, p.peer.config, target)
	if err != nil {
		return spareFlow{}, err
	}
	stop := contextutils.AfterFunc(ctx, func() { _ = conn.Close() })
	defer func() {
		stop()
		if err != nil {
			_ = conn.Close()
		}
	}()
	x, err := p.joinHello(w, id)
	if err != nil {
		return spareFlow{}, err
	}
	choice := p.peer.chooseFlow(conn, p.flowSite(w, id, offset), id != 0, previous, avoid)
	h := &p.peer.look
	v := h.sent(addrPort(conn.remote), choice.name)
	_, err = x.quicHandshake(ctx, conn, choice.name, nil, 0)
	if err != nil {
		return spareFlow{}, err
	}
	h.answered(v)
	if x.gone {
		err = errSessionClosed
		return spareFlow{}, err
	}
	return spareFlow{conn, x.returnID(w, id), choice}, nil
}

func (s *session) prepareFlow(p *udpPath, now time.Time) {
	r, plan, w := p.renew, s.plan, s.wire
	id, count := p.id, len(r.targets)
	previous, avoid := p.choice.name, ""
	if r.test != nil && count == 1 {
		avoid = previous
	}
	offset := r.attempt
	r.attempt += count
	r.opening++
	r.next = now.Add(flowSpacing)
	s.workers.Add(1)
	go func() {
		defer s.workers.Done()
		ctx, cancel := context.WithTimeout(r.ctx, handshakeTimeout)
		defer cancel()
		res, _ := raceDials(ctx, count, count, func(ctx context.Context, i int) (spareFlow, error) {
			return plan.openSpare(ctx, w, id, r.targets[i], offset+i, previous, avoid)
		}, func(f spareFlow) { _ = f.Close() })
		s.mu.Lock()
		r.opening--
		current := s.paths[id]
		if s.closed != nil || plan != s.plan || current == nil || current.renew != r || r.ctx.Err() != nil {
			s.mu.Unlock()
			if res.err == nil {
				_ = res.value.Close()
			}
			return
		}
		switch {
		case res.err == nil:
			r.ready = append(r.ready, res.value)
			r.backoff = 0
		case errors.Is(res.err, errSessionClosed):
			plan.gone, plan.retry = true, time.Time{}
		default:
			r.backoff = min(handshakeTimeout, max(2*r.backoff, max(80*time.Millisecond, 2*plan.trip)))
			r.next = time.Now().Add(r.backoff)
		}
		s.reschedule()
		s.mu.Unlock()
	}()
}

func (s *session) useFlow(old *udpPath, now time.Time) {
	r := old.renew
	f := r.ready[0]
	r.ready[0] = spareFlow{}
	r.ready = r.ready[1:]
	if t := r.test; t != nil && len(r.targets) > 1 && f.choice.started.Before(t.at) && sameAddr(f.remote, old.remote) {
		// The entire port may have stopped answering since this handshake.
		s.workers.Add(1)
		go func() {
			defer s.workers.Done()
			_ = f.Close()
		}()
		s.reschedule()
		return
	}
	p := newPath(old.id, f.remote, s.baseMTU, now)
	p.conn, p.flow, p.choice, p.heldFor = f.PacketConn, f.id, f.choice, old.heldFor
	if test := r.test; test != nil {
		if len(test.sent) > 0 && s.wire.caps&capProbed != 0 {
			test.incoming = old.rx.packets - old.budget.incoming
			test.acknowledged = old.budget.acknowledged
			test.settled = old.budget.settled || old.budget.first == 0
			p.prior = test
		}
		for _, m := range s.muxes {
			if l := m.lanes[p.id]; l != nil {
				m.lostLane(l, now)
			}
		}
	}
	if f.choice.credit > trialCredit && r.test == nil {
		p.renew, old.renew = r, nil
	} else {
		s.cancelRenewal(old)
	}
	s.rebind(p, old, now)
	s.plan.hop.latest = now
	if p.id == 0 {
		s.remote, s.plan.primary = p.remote, addrPort(p.remote)
	}
	credit := p.choice.credit
	if p.prior != nil {
		// Ask for the receipt bitmap before releasing the accumulated
		// backlog into another potentially short flow.
		held := uint16(min(uint64(math.MaxUint16), max(old.carried(), 2*minFlowPackets)))
		if credit == 0 || credit > held {
			credit = held
		}
		b := s.probeFrame(math.MaxUint32, 100+randv2.IntN(100))
		b[0] |= flagWantReport
		s.queueFrame(p, outboundFrame{data: b, filler: true})
	} else if credit > trialCredit {
		s.emitOn(p, []byte{frameKeepalive})
	} else {
		s.probe(p)
	}
	s.setCredit(p.id, credit)
	s.workers.Add(1)
	go s.readPath(p, s.wire)
	// Replies already on the way to the old socket still belong to this
	// session, including UDP datagrams that will not be retransmitted.
	done := s.plan.ctx.Done()
	s.workers.Add(1)
	go func() {
		defer s.workers.Done()
		timer := time.NewTimer(drainTime)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-done:
		}
		_ = old.conn.Close()
	}()
}

func (s *session) renewFlows(now, next time.Time) time.Time {
	plan := s.plan
	if plan.gone || plan.renew != nil || plan.hop.requested || plan.ctx.Err() != nil || s.mayRest() {
		return next
	}
	for _, p := range s.paths {
		if p == nil {
			continue
		}
		if p.choice.trial != 0 && p.carried() >= p.choice.trial {
			plan.peer.owner.lookCache.recordFlow(p.choice, p.carried(), true, now)
			p.choice.trial, p.choice.credit, p.choice.explore = 0, 0, false
			s.setCredit(p.id, 0)
			s.cancelRenewal(p)
		}
		// Once another path has gone beyond this one's cutoff, leave
		// the short path available for probes and failover only.
		held := p.prior != nil && !p.budget.settled
		if n := p.choice.credit; !held && n > trialCredit && n < longFlowPackets {
			credit := n
			for _, other := range s.paths {
				if other != nil && other != p && other.budget.credit == 0 && other.canSend() && other.carried() >= 2*uint64(n) {
					credit = trialCredit
					break
				}
			}
			s.setCredit(p.id, credit)
			if credit == trialCredit {
				s.cancelRenewal(p)
				continue
			}
		}
		due := s.flowDoubtAt(p)
		silent := !due.IsZero() && !now.Before(due)
		if !silent {
			next = earlier(next, due)
		}
		credit := p.budget.credit
		used := p.usedOnFlow()
		limited := credit > trialCredit && !held
		share := flowShare(credit)
		// Establishing the new binding costs a greeting. On short flows
		// that alone can reach the watermark, even when both ends are idle.
		if !silent && (!limited || !p.budget.active || used < max(1, share/3)) {
			continue
		}
		if p.renew == nil {
			p.renew = plan.newFlowRenewal(addrPort(p.remote))
		}
		r := p.renew
		if silent && r.test == nil {
			r.test = s.testFlow(p, now)
		}
		depth := 1
		if limited && s.wire.caps&capCredit != 0 {
			// One race can leave a returning handshake at each port.
			// Keep the winners within the peer's return address history.
			room := max(1, maxStandby/len(r.targets))
			depth = min(room, max(3, int(s.handshakeRTT/flowSpacing)))
		}
		if len(r.ready)+r.opening < depth {
			if now.Before(r.next) {
				next = earlier(next, r.next)
			} else {
				s.prepareFlow(p, now)
				next = earlier(next, r.next)
			}
		}
		if len(r.ready) == 0 || p.writes.pending != 0 && (!silent || s.stalled&(1<<p.id) == 0) {
			continue
		}
		threshold := max(1, int(share)-2)
		if s.wire.caps&capCredit == 0 {
			threshold = (threshold + 1) / 2
		}
		if silent || limited && used >= uint64(threshold) {
			s.useFlow(p, now)
		}
	}
	return next
}
