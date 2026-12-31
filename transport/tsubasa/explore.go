package tsubasa

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/metacubex/randv2"
	"golang.org/x/exp/slices"
)

func sameAddr(a, b net.Addr) bool {
	if x, y := addrPort(a), addrPort(b); x.IsValid() && y.IsValid() {
		return x == y
	}
	return a != nil && b != nil && a.String() == b.String()
}

// The handshake fixes the server IP for this session. Without an explicit
// port list, authenticated declarations can add ports on that IP.
type pathPlan struct {
	hop                        rotation
	gone, anew                 bool
	peer                       *clientPeer
	renew                      *renewal
	retry, lastSent            time.Time
	ctx                        context.Context
	cancel                     context.CancelFunc
	dial                       DialFunc
	server, primary, preferred netip.AddrPort
	thirds                     ipRoute
	checkThirds                byte
	ports, spare               []uint16
	places                     []netip.AddrPort
	hold                       []netip.AddrPort
	dead                       map[netip.AddrPort]bool
	opening                    bool
	initial, check, next, seen time.Time
	draws, inUse               int
	siteIndex                  int
	trip                       time.Duration
	trial                      byte
	began, judged              time.Time
}

const (
	thirdsReceived = 1 << iota
	thirdsDelivered
)

// Observations can come from different ports of the same pair of IPs.
// Stop looking as soon as a large packet has passed in each direction.
func (s *session) noteLargePacket(p *udpPath, direction byte) {
	plan := s.plan
	if plan == nil || plan.checkThirds&direction == 0 {
		return
	}
	if addrPort(p.remote).Addr() != plan.thirds.server || addrPort(p.conn.LocalAddr()).Addr() != plan.thirds.local {
		return
	}
	plan.checkThirds &^= direction
	if plan.checkThirds == 0 {
		plan.peer.owner.lookCache.setThirds(plan.thirds, true)
	}
}

func (p *pathPlan) endpoints(config Config) []netip.AddrPort {
	if !p.server.IsValid() {
		return config.endpoints(p.primary, p.ports)
	}
	return config.endpoints(p.server, p.ports)
}

func (s *session) learnPorts(value []byte) {
	plan := s.plan
	if len(s.config.Ports) != 0 || !plan.primary.IsValid() || len(value) < 2 || len(value)%2 != 0 || len(value) > 2*maxPorts {
		return
	}
	var ports, spare []uint16
	list := &ports
	for ; len(value) > 0; value = value[2:] {
		port := be.Uint16(value)
		if port == 0 {
			list = &spare
			continue
		}
		if !slices.Contains(ports, port) && !slices.Contains(spare, port) {
			*list = append(*list, port)
		}
	}
	if len(ports) == 0 {
		return
	}
	if len(ports) == 1 && len(plan.ports) == 0 {
		ports[0] = plan.primary.Port()
	}
	old := plan.places
	plan.ports, plan.spare = ports, spare
	plan.places = plan.endpoints(s.config)
	if !slices.Contains(plan.places, plan.preferred) && !(plan.preferred.Addr() == plan.server.Addr() && slices.Contains(spare, plan.preferred.Port())) {
		plan.preferred = netip.AddrPort{}
	}
	if s.wire.mode == quic && plan.peer != nil {
		plan.peer.look.keep(plan)
	}
	if s.config.DialPath != nil && len(plan.places) > 1 {
		s.limit = s.config.Paths
		if len(ports) == 1 {
			s.declare(fieldCarry, []byte{byte(s.limit) | carryFew})
		}
	}
	s.pathChanged()
	if len(old) == 0 || s.config.DialPath == nil {
		return
	}
	// A local listener may have been withdrawn. Retire its sockets only
	// when another authenticated route remains usable.
	var removed []*udpPath
	usable := false
	for _, p := range s.paths {
		if p == nil {
			continue
		}
		addr := addrPort(p.remote)
		if slices.Contains(plan.places, addr) {
			usable = usable || !p.dead && p.tx.reported
		} else if slices.Contains(old, addr) {
			removed = append(removed, p)
		}
	}
	if usable {
		for _, p := range removed {
			s.removePath(p)
			s.workers.Add(1)
			go func(conn net.PacketConn) {
				defer s.workers.Done()
				_ = conn.Close()
			}(p.conn)
		}
	}
}

func (s *session) startClient(c *Client) {
	s.startPaths(c)
	go s.run()
}

func (s *session) startPaths(c *Client) {
	s.inbox.bind(s)
	ctx, cancel := context.WithCancel(c.ctx)
	now := time.Now()
	s.plan = &pathPlan{
		ctx: ctx, cancel: cancel, dial: c.dialer.Dial, server: s.serverAddr, primary: addrPort(s.remote), peer: c.clientPeer,
		siteIndex: s.siteIndex, trip: s.handshakeRTT,
		initial: now.Add(time.Duration(randv2.IntN(int(100 * time.Millisecond)))),
		next:    now.Add(5 * time.Second),
	}
	if s.wire.mode != quic && s.wire.caps&capThirds != 0 {
		s.plan.thirds = ipRoute{server: s.plan.primary.Addr(), local: addrPort(s.paths[0].conn.LocalAddr()).Addr()}
		if s.plan.thirds.valid() {
			s.plan.checkThirds = thirdsReceived | thirdsDelivered
		}
	}
	// The authenticated hello can be the last packet to get through on
	// this port. These alternatives are only for a replacement handshake.
	s.plan.hop.schedule(now, s.config.hopInterval())
	s.plan.hop.latest = now
	carry := byte(s.config.Paths)
	s.plan.hold = s.config.Also
	if len(s.config.Ports) != 0 {
		s.paths[0].heldFor = s.plan.primary
		s.plan.ports = s.config.Ports
		s.plan.places = s.plan.endpoints(s.config)
		s.plan.hold = slices.Clone(s.config.Also)
		for _, port := range s.config.Ports {
			s.plan.hold = append(s.plan.hold, netip.AddrPortFrom(s.plan.server.Addr(), port))
		}
		s.limit = s.config.Paths
		carry |= carryFew
	} else if len(s.wire.spare) > 0 && s.plan.primary.IsValid() && s.config.DialPath != nil {
		s.plan.ports = []uint16{s.plan.primary.Port()}
		s.plan.spare = s.wire.spare
		s.plan.places = s.plan.endpoints(s.config)
		if s.wire.mode == quic {
			c.look.keep(s.plan)
		}
	}
	if s.wire.caps&capShort == 0 && !s.cal.known {
		s.checkLengths()
	}
	if s.cal.known || s.baseMTU < s.config.MTU {
		s.announceSizes()
	}
	s.declare(fieldCarry, []byte{carry})
	s.requestReports()
	if s.canRenewFlows() {
		s.setCredit(0, s.paths[0].choice.credit)
	}
	for _, p := range s.paths {
		if p != nil {
			s.probe(p)
			s.workers.Add(1)
			go s.readPath(p, s.wire)
		}
	}
}

func (s *session) readPath(p *udpPath, w *wire) {
	defer s.workers.Done()
	buf := make([]byte, maxPacketSize)
	for {
		n, _, err := p.conn.ReadFrom(buf)
		if tooLarge(err) {
			continue
		}
		if err != nil {
			s.lostPath(p, err)
			return
		}
		// This reader can outlive a link replacement.
		q := &s.inbox
		q.mu.Lock()
		if q.wire == nil {
			q.mu.Unlock()
			return
		}
		s.queuePacket(receivedPacket{wire: w}, buf[:n])
		q.mu.Unlock()
	}
}

func (s *session) removePath(p *udpPath) {
	s.cancelRenewal(p)
	p.stopWriter()
	h := p.hint()
	s.savedPaths[p.id] = &h
	s.paths[p.id] = nil
	if s.plan != nil && s.rest.pending&(1<<p.id) == 0 {
		s.setCredit(p.id, 0)
	}
	if s.plan != nil && s.plan.trial == p.id {
		s.plan.trial = 0
	}
	s.selectPaths()
	s.pathChanged()
}

func (s *session) lostPath(p *udpPath, err error) {
	s.mu.Lock()
	if s.closed != nil || s.paths[p.id] != p {
		s.mu.Unlock()
		return
	}
	s.removePath(p)
	if err == errSessionClosed {
		s.plan.gone, s.plan.retry = true, time.Time{}
		s.reschedule()
	} else if s.activePaths == 0 {
		if errors.Is(err, net.ErrClosed) || s.plan.ctx.Err() != nil {
			s.shutdown(err)
		} else {
			// A failed route can report an I/O error before the next
			// sweep. Keep the streams for a fresh handshake.
			s.plan.gone = true
			s.plan.retry = time.Now().Add(200 * time.Millisecond)
			s.reschedule()
		}
	} else {
		s.plan.mark(addrPort(p.remote), true)
		s.plan.draws = 0
		s.plan.next = time.Now()
		if !p.tx.reported {
			s.plan.initial = time.Now().Add(time.Second)
		}
	}
	s.mu.Unlock()
	_ = p.conn.Close()
}

func (p *pathPlan) mark(addr netip.AddrPort, dead bool) {
	if !dead {
		delete(p.dead, addr)
		return
	}
	if p.dead == nil {
		p.dead = make(map[netip.AddrPort]bool)
	}
	p.dead[addr] = true
}

func (p *pathPlan) draw(filter netip.AddrPort) netip.AddrPort {
	var choices []netip.AddrPort
	for _, addr := range p.places {
		if filter.IsValid() && (addr.Addr() != filter.Addr() || filter.Port() != 0 && addr != filter) {
			continue
		}
		if !p.dead[addr] {
			choices = append(choices, addr)
		}
	}
	if len(choices) == 0 {
		if filter.IsValid() {
			return netip.AddrPort{}
		}
		choices = p.places
	}
	return choices[randv2.IntN(len(choices))]
}

// Reserve one flow per additional address and per configured server port.
func (s *session) holdAddress(free int) bool {
	plan := s.plan
	for _, addr := range plan.hold {
		if addr.Addr() == plan.server.Addr() && addr.Port() == 0 {
			continue
		}
		found := false
		for _, p := range s.paths {
			if p == nil {
				continue
			}
			at := p.heldFor
			if !at.IsValid() {
				at = addrPort(p.remote)
			}
			if at.Addr() == addr.Addr() && (addr.Port() == 0 || addr == at) {
				p.heldFor = at
				found = true
				break
			}
		}
		if found {
			continue
		}
		target := plan.draw(addr)
		if !target.IsValid() {
			continue
		}
		if free < 0 {
			for i, p := range s.paths {
				if i != 0 && byte(i) != plan.trial && p != nil && p.dead && !p.heldFor.IsValid() {
					free = i
					break
				}
			}
		}
		if free >= 0 {
			s.dialPath(byte(free), target, pathHeld)
			return true
		}
	}
	return false
}

func (p *pathPlan) wait() time.Duration {
	return min(10*time.Minute, time.Duration(p.draws+1)*4*time.Second)
}

// Incoming use is relative to the last application packet on any path.
// A rest must not make a path the peer is still using look replaceable.
func (s *session) latestInput() time.Time {
	var latest time.Time
	for _, p := range s.paths {
		if p != nil && p.lastData.After(latest) {
			latest = p.lastData
		}
	}
	return latest
}

func (p *udpPath) incoming(latest time.Time, within time.Duration) bool {
	return !p.lastData.IsZero() && latest.Sub(p.lastData) < within
}

func (s *session) used(p *udpPath, now, latest time.Time) bool {
	return s.activePaths&(1<<p.id) != 0 || now.Sub(p.lastSent) < 3*time.Second || p.incoming(latest, 3*time.Second)
}

func (p *pathPlan) finishTrial(now time.Time) {
	p.trial = 0
	p.next = now.Add(p.wait())
}

func (s *session) reviewTrial(now, latest time.Time, best delivery) {
	plan := s.plan
	p := s.paths[plan.trial]
	if p == nil || p.dead || s.used(p, now, latest) {
		plan.finishTrial(now)
		return
	}
	if plan.judged.IsZero() && p.judged && p.rx.loss.counted >= judgeSamples {
		plan.judged = now
		return
	}
	if now.Sub(plan.began) <= 40*time.Second {
		if plan.judged.IsZero() || now.Sub(plan.judged) < 3*time.Second {
			return
		}
		in := p.rx.loss.delivery
		if in.sent >= knownSamples && (best.sent == 0 || betterLoss(in.loss(), in.sent, best.loss(), best.sent)) {
			// The reverse path looks better here. Give the server time
			// to reach the same conclusion from our reports.
			return
		}
	}
	plan.finishTrial(now)
}

func (s *session) explore(now, next time.Time, busy bool) time.Time {
	plan := s.plan
	if plan.gone || plan.opening || plan.renew != nil || plan.ctx.Err() != nil || s.rest.pending != 0 {
		return next
	}
	count, free := 0, -1
	for i, p := range s.paths {
		if p != nil {
			count++
		} else if i != 0 && free < 0 {
			free = i
		}
	}
	if len(plan.places) == 0 && len(plan.ports) > 0 {
		plan.places = plan.endpoints(s.config)
	}
	if free >= 0 && count < max(s.config.Paths, len(s.config.Ports)) {
		if now.Before(plan.initial) {
			return earlier(next, plan.initial)
		}
		if len(s.config.Ports) != 0 && s.holdAddress(free) {
			return next
		}
		if count < s.config.Paths {
			target := plan.primary
			if len(plan.places) > 0 && !slices.Contains(plan.places, target) {
				target = plan.places[0]
			}
			s.dialPath(byte(free), target, pathInitial)
			return next
		}
	}
	// Keep the carrying flow available while a separate one tries the
	// remaining names. Do not allocate a second scout to the same endpoint.
	if p := s.paths[0]; busy && free >= 0 && p != nil && p.choice.explore && p.choice.credit > trialCredit {
		found := false
		for _, other := range s.paths[1:] {
			if other != nil && (sameAddr(other.remote, p.remote) || other.budget.credit == trialCredit) {
				found = true
				break
			}
		}
		if !found {
			if now.Before(plan.initial) {
				return earlier(next, plan.initial)
			}
			s.dialPath(byte(free), addrPort(p.remote), pathHeld)
			return next
		}
	}
	if !busy || s.config.DialPath == nil || len(plan.places) < 2 || s.silent(now) {
		return next
	}
	if now.Before(plan.check) {
		return earlier(next, plan.check)
	}
	plan.check = now.Add(time.Second)
	next = earlier(next, plan.check)
	if gap := now.Sub(plan.seen); !plan.seen.IsZero() && gap > 3*time.Second {
		plan.next = plan.next.Add(gap)
		plan.began = plan.began.Add(gap)
		if !plan.judged.IsZero() {
			plan.judged = plan.judged.Add(gap)
		}
	}
	plan.seen = now
	if s.holdAddress(free) {
		return next
	}
	kept := 0
	latest := s.latestInput()
	var best delivery
	inUse, replace, worst := 0, -1, -1.
	var primaryLive, failed bool
	var preferred netip.AddrPort
	for i, p := range s.paths {
		if p == nil {
			continue
		}
		addr := addrPort(p.remote)
		used := s.used(p, now, latest)
		incoming := count == 1 || p.incoming(latest, 3*time.Second)
		if s.activePaths&(1<<i) != 0 || incoming {
			inUse++
		}
		if incoming && p.rx.loss.sent >= knownSamples && (best.sent == 0 || p.rx.loss.loss() < best.loss()) {
			best = p.rx.loss.delivery
		}
		known := p.tx.all.sent >= knownSamples
		heard := p.rx.loss.sent >= knownSamples
		if p.dead || used || known || heard {
			plan.mark(addr, p.dead)
		}
		if p.dead {
			failed = failed || used
		} else if addr == plan.primary {
			primaryLive = true
		} else if used {
			preferred = addr
		}
		if used && (p.renew != nil || p.choice.credit > trialCredit && p.choice.credit < longFlowPackets) {
			// A short-lived flow is already looking for a replacement.
			return next
		}
		if p.heldFor.IsValid() && i != 0 {
			kept++
		}
		if i == 0 || used || p.heldFor.IsValid() && !p.dead || p.incoming(latest, 30*time.Second) {
			continue
		}
		cost := 2.
		if known && heard {
			cost = p.tx.all.loss() + p.rx.loss.loss()
		}
		if cost > worst {
			replace, worst = i, cost
		}
	}
	if !primaryLive && preferred.IsValid() && plan.preferred != preferred {
		plan.preferred = preferred
		if s.wire.mode == quic && plan.peer != nil {
			plan.peer.look.keep(plan)
		}
	}
	if failed || inUse < plan.inUse {
		plan.draws, plan.next = 0, now
	}
	plan.inUse = inUse
	if plan.trial != 0 {
		s.reviewTrial(now, latest, best)
		return next
	}
	if now.Before(plan.next) {
		return earlier(next, plan.next)
	}
	if replace < 0 {
		if count >= min(2*s.config.Paths+2+kept, maxPaths) || free < 0 {
			return next
		}
		replace = free
	}
	s.dialPath(byte(replace), plan.draw(netip.AddrPort{}), pathTrial)
	return next
}

type pathPurpose byte

const (
	pathInitial pathPurpose = iota
	pathTrial
	pathHeld
	pathBack
)

func (s *session) dialPath(id byte, target netip.AddrPort, purpose pathPurpose) {
	s.plan.opening = true
	s.workers.Add(1)
	go s.openPath(id, target, purpose, s.plan, s.wire, s.config)
}

func (p *pathPlan) dialTarget(ctx context.Context, config Config, target netip.AddrPort) (dialedSocket, error) {
	if config.DialPath != nil && target.IsValid() {
		return config.dialAt(ctx, target)
	}
	conn, err := dialSocket(ctx, p.dial)
	if err == nil && target.IsValid() && addrPort(conn.remote) != target {
		// A new DNS answer requires a new session.
		_ = conn.Close()
		return dialedSocket{}, errSessionClosed
	}
	return conn, err
}

func (s *session) openPath(id byte, target netip.AddrPort, purpose pathPurpose, plan *pathPlan, w *wire, config Config) {
	defer s.workers.Done()
	trial := purpose == pathTrial
	ctx, cancel := context.WithTimeout(plan.ctx, handshakeTimeout)
	defer cancel()
	conn, err := plan.dialTarget(ctx, config, target)
	if err == nil && config.Look == "quic" {
		conn.PacketConn, err = plan.joinQUIC(ctx, conn, w, id)
	}
	s.mu.Lock()
	now := time.Now()
	plan.opening = false
	s.pathChanged()
	old := s.paths[id]
	// An old route may have regained traffic while the new socket was
	// being dialed. Never displace it in that case.
	removed := purpose != pathBack && s.config.DialPath != nil && len(plan.places) > 0 && !slices.Contains(plan.places, target)
	if err != nil || ctx.Err() != nil || s.closed != nil || plan != s.plan || removed || old != nil && !(purpose == pathHeld && old.dead) && s.used(old, now, s.latestInput()) {
		if purpose == pathBack && s.plan == plan && plan.ctx.Err() == nil {
			if s.activePaths == 0 || err == errSessionClosed {
				plan.gone, plan.retry = true, time.Time{}
			} else {
				s.rest.clear(id)
			}
			s.reschedule()
		} else if err != nil && len(config.Ports) != 0 {
			plan.mark(target, true)
		} else if err != nil {
			for _, addr := range plan.places {
				if addr.Addr() == target.Addr() {
					plan.mark(addr, true)
				}
			}
		}
		if trial {
			plan.finishTrial(now)
		} else {
			plan.initial = now.Add(time.Second)
		}
		s.mu.Unlock()
		if conn.PacketConn != nil {
			_ = conn.Close()
		}
		return
	}
	if trial {
		plan.trial, plan.began, plan.judged = id, now, time.Time{}
		plan.draws++
	} else {
		plan.initial = now.Add(time.Duration(randv2.IntN(int(100 * time.Millisecond))))
	}
	p := newPath(id, conn.remote, s.baseMTU, now)
	p.conn = conn.PacketConn
	if purpose == pathHeld {
		p.heldFor = target
	}
	if flow, ok := p.conn.(*quicFlow); ok {
		p.flow, p.choice = flow.id, flow.choice
	}
	if old != nil {
		s.cancelRenewal(old)
	}
	if purpose == pathBack {
		s.resumeFlow(p, now)
	} else {
		s.installPath(p, now)
	}
	plan.hop.latest = now
	if s.canRenewFlows() {
		s.setCredit(id, p.choice.credit)
	}
	s.probe(p)
	s.workers.Add(1)
	go s.readPath(p, s.wire)
	s.mu.Unlock()
	if old != nil {
		_ = old.conn.Close()
	}
}

// A QUIC-looking flow starts with its own Initial. Its reply authenticates
// the exchange, but subsequent packets use the original session's keys.
