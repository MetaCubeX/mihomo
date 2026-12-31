package tsubasa

import (
	"context"
	"time"
)

// An explicit invitation to reconnect uses the measured handshake RTT
// while the peer is starting up. Ordinary handshakes back off exponentially.
type invitation struct {
	start   time.Time
	minimum time.Duration
}

// Allow an invited peer time to restart, including on parallel QUIC dials.
func (i *invitation) timeout() time.Duration {
	if i != nil {
		return 2 * handshakeTimeout
	}
	return handshakeTimeout
}

func (i *invitation) delay(now time.Time) time.Duration {
	return min(10*time.Second, max(i.minimum, now.Sub(i.start)/4))
}

type renewal struct {
	backup  *clientPeer
	grace   time.Time
	forced  bool
	invited *invitation
	site    *siteHello
	late    <-chan bool
	failed  bool
	since   time.Time
	asked   time.Time
	wait    time.Duration
	cancel  context.CancelFunc
}

func (s *session) answeredAgain(r *renewal, now time.Time) bool {
	if s.plan.gone || r.forced {
		return false
	}
	if !r.since.IsZero() {
		return s.arrived.After(r.since)
	}
	return !s.silent(now)
}

func (s *session) askAll(r *renewal, now time.Time) {
	r.asked = now
	for _, p := range s.paths {
		if p != nil {
			r.wait = max(r.wait, s.answerWait(p))
			s.probe(p)
		}
	}
}

// Keep using the current link while trying a new handshake. The same gate
// serializes this with the first dial, replacement after close and Close.
func (s *session) renewLink(now, next time.Time) time.Time {
	plan := s.plan
	if plan.peer == nil || plan.renew != nil || plan.opening || plan.ctx.Err() != nil {
		return next
	}
	if now.Before(plan.retry) {
		return earlier(next, plan.retry)
	}
	if !plan.gone && !plan.hop.requested && s.canRenewFlows() {
		for _, p := range s.paths {
			if p != nil && p.renew != nil && p.renew.test != nil {
				// Let the returning flow answer while keeping a full link
				// handshake available if the server is no longer reachable.
				until := p.renew.test.at.Add(max(time.Second, 4*s.handshakeRTT))
				if now.Before(until) {
					return earlier(next, until)
				}
			}
		}
	}
	var since time.Time
	if !plan.gone && !plan.hop.requested && s.wire.mode == quic {
		since = s.unanswered(now, true)
		if !since.IsZero() && len(plan.places)+len(plan.spare) < 2 && !s.silent(now) {
			return next
		}
	}
	if !plan.gone && since.IsZero() {
		if !plan.hop.requested && !s.silent(now) {
			return next
		}
		if due := s.epoch.Add(1500 * time.Millisecond); now.Before(due) {
			return earlier(next, due)
		}
	}
	c := plan.peer.owner
	select {
	case c.gate <- struct{}{}:
	default:
		return earlier(next, now.Add(20*time.Millisecond))
	}
	ctx, cancel := context.WithTimeout(plan.ctx, 2*handshakeTimeout)
	r := &renewal{since: since, cancel: cancel, forced: plan.hop.requested}
	plan.hop.requested = false
	if !since.IsZero() {
		r.site = c.look.suspect(plan.primary, s.arrived, since)
	}
	if plan.anew {
		r.invited = &invitation{start: now, minimum: min(250*time.Millisecond, max(50*time.Millisecond, 2*s.handshakeRTT))}
	}
	if !r.forced && len(c.peers) > 1 && (plan.gone || s.silent(now)) && s.sentIntoSilence(now) {
		r.backup = c.peers[(c.index+1)%len(c.peers)]
		r.grace = now.Add(s.handshakeRTT)
		if plan.anew {
			r.grace = r.grace.Add(handshakeTimeout)
		}
	}
	plan.renew = r
	if !plan.gone && !r.forced {
		s.askAll(r, now)
	}
	if r.backup != nil {
		for _, p := range s.paths {
			if p != nil {
				r.wait = max(r.wait, s.answerWait(p))
			}
		}
		r.grace = r.grace.Add(r.wait)
	}
	s.workers.Add(1)
	go c.renew(ctx, s, r)
	return next
}

func (c *Client) renew(ctx context.Context, s *session, r *renewal) {
	defer s.workers.Done()
	defer func() { <-c.gate }()
	defer r.cancel()
	peer := c.clientPeer
	fresh, selected, err := peer.replacement(ctx, r)
	if err == nil && ctx.Err() == nil {
		s.mu.Lock()
		wait := !r.forced && !s.plan.gone && s.closed == nil && !s.answeredAgain(r, time.Now())
		if wait && time.Since(r.asked) > r.wait {
			s.askAll(r, time.Now())
		}
		s.mu.Unlock()
		if wait {
			timer := time.NewTimer(time.Until(r.asked.Add(r.wait)))
			select {
			case <-ctx.Done():
				timer.Stop()
			case <-timer.C:
			}
		}
	}

	s.mu.Lock()
	s.plan.renew = nil
	now := time.Now()
	if r.site != nil {
		defer func() {
			if r.site != nil {
				peer.look.resolve(r.site, false, false, 0)
			}
		}()
	}
	if err != nil || ctx.Err() != nil || s.closed != nil || s.answeredAgain(r, now) {
		s.plan.retry = now.Add(time.Second)
		if s.plan.gone {
			s.plan.retry = now.Add(200 * time.Millisecond)
		}
		s.reschedule()
		s.mu.Unlock()
		if fresh != nil {
			fresh.discard()
		}
		return
	}
	if site := r.site; site != nil {
		r.site = nil
		moved := selected == peer && addrPort(fresh.remote) != site.to
		if moved && r.late != nil {
			c.pending.Add(1)
			go func() {
				defer c.pending.Done()
				peer.look.resolve(site, true, <-r.late, 0)
			}()
		} else {
			peer.look.resolve(site, moved, r.failed, now.Sub(r.since))
		}
	}
	if selected != peer {
		c.replaceSession(s, selected, fresh)
	} else {
		s.replaceLink(c, fresh, now, false)
	}
	s.mu.Unlock()
}

func (s *session) replaceLink(c *Client, fresh *session, now time.Time, updated bool) {
	s.stopPlan()
	s.startDrain(now)
	if !updated && s.config.Autotune > 0 {
		fresh.wire.mode = s.wire.mode
	}
	if addrPort(s.remote).Addr().Unmap() == addrPort(fresh.remote).Addr().Unmap() {
		if !updated {
			fresh.inheritCalibration(s)
		}
		fresh.inheritLink(s)
	}
	if updated {
		s.config = fresh.config
		s.tune = prefixTrial{}
		for _, m := range s.muxes {
			m.tx.disableTailRepair = s.config.DisableTailRepair
			m.resize(s.config.limits())
		}
	}
	s.linkState = fresh.linkState
	s.resumeStreams(now)
	s.announceMove(now)
	s.startPaths(c)
}

// A full token on a newly authenticated server link can name an existing
// mux under the same credential. Do not move it back on late traffic.
// If a session or listener is changing concurrently, the sender will
// repeat its full token until it hears a reply.
func (s *session) continueStream(token uint32, p streamPacket, now time.Time) bool {
	server := s.server
	if server == nil || len(s.muxes) > 0 {
		return false
	}
	old := server.streamOwner(s.identity, token)
	if old == nil || old == s {
		return false
	}
	if !server.handshakeMu.TryLock() {
		return true
	}
	defer server.handshakeMu.Unlock()
	old.mu.Lock()
	defer old.mu.Unlock()
	m := old.muxes[token]
	if old.closed != nil || m == nil {
		return false
	}
	if len(old.muxes) != 1 || s.linkSerial <= old.linkSerial {
		return true
	}

	old.finishDrain()
	server.mu.Lock()
	if server.sessions[s.wire.id] != s || server.sessions[old.wire.id] != old {
		server.mu.Unlock()
		return true
	}
	old.startDrain(now)
	server.sessions[s.wire.id] = old
	s.inheritLink(old)
	s.stopWriters()
	old.linkState = s.linkState
	old.inbox.bind(old)
	s.paths = [maxPaths]*udpPath{}
	server.mu.Unlock()
	s.shutdown(errSessionClosed)
	old.resumeStreams(now)
	m.peerKnows = true
	m.queueInput(p)
	return true
}

// A replacement link has its own packet numbers, queues and clocks. Keep
// only the measurements which can be checked again on the new route.
func (s *session) inheritLink(old *session) {
	var best rateHint
	for i, p := range old.paths {
		var h pathHint
		if p != nil {
			h = p.hint()
		} else if old.savedPaths[i] != nil {
			h = *old.savedPaths[i]
		}
		if h.rate.trip > 0 && h.rate.bandwidth > best.bandwidth {
			best = h.rate
		}
		if h.mtu > 0 && h.mtu < s.maxWireSize() {
			if q := s.paths[i]; q != nil {
				s.restoreMTU(q, h.mtu)
			} else {
				s.savedPaths[i] = &pathHint{mtu: h.mtu}
			}
		}
	}
	if p := s.paths[s.steady]; p != nil && best.bandwidth > 0 && p.tx.rate.resume == nil {
		p.tx.rate.resume = &rateResume{hint: best}
	}
	s.updateMTU()
	if s.along != nil && old.along != nil {
		for i, d := range old.along.paths {
			if d == nil {
				continue
			}
			if s.along.paths[i] == nil {
				s.along.paths[i] = &datagramLoss{}
			}
			next := s.along.paths[i]
			next.all, next.rested, next.clean = d.all, d.rested, d.clean
		}
	}
	if g, prev := s.group, old.group; g != nil && prev != nil {
		g.redundancy, g.wide, g.rest, g.requested = min(g.size, prev.redundancy), prev.wide, prev.rest, true
		if s.config.FECMin == old.config.FECMin && s.config.FECMax == old.config.FECMax && s.config.FECTarget == old.config.FECTarget {
			g.feedback.calm, g.feedback.asked, g.feedback.loss = prev.feedback.calm, prev.feedback.asked, prev.feedback.loss
		}
		g.feedback.begin(s, time.Now())
		if g.history != nil && prev.history != nil {
			g.history.loss = prev.history.loss
		}
	}
}

func (s *session) resumeStreams(now time.Time) {
	for _, m := range s.muxes {
		m.remember()
		m.astray(now)
		m.scheduler = scheduler{}
		m.measureRate(now, nil)
		m.peerKnows = false
		m.tx.unacked = nil
		m.tx.unsettled = 0
		m.tx.lastSend = time.Time{}
		m.tx.backoff, m.tx.probes = 0, 0
	}
	s.previous.detach()
	// A datagram writer may still be waiting for room on the old link.
	s.writable.wake()
	s.reschedule()
}

func (m *mux) astray(now time.Time) {
	for _, l := range m.lanes {
		if l != nil {
			m.lostLane(l, now)
		}
	}
	m.tx.ping = true
	if m.rx.largest > 0 {
		m.rx.ackAt = now
	}
}
