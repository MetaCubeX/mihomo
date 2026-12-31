package tsubasa

import (
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	frameTypeMask  = 0x3f
	flagWantReport = 0x40
	flagFields     = 0x80

	frameNone         = 0x00
	frameKeepalive    = 0x03
	frameProbeRequest = 0x04
	frameProbe        = 0x05
	frameKEM          = 0x0e
	frameStream       = 0x0f
	frameShortStream  = 0x13

	streamTokenOffset     = 1 + 2 // type, length
	streamHeaderSize      = streamTokenOffset + 4
	shortStreamHeaderSize = 1 + 1 // type and low token byte

	keepMoved = 1
	keepOver  = 2
	keepAnew  = 1 // flag following keepOver
)

// Handler takes ownership of an accepted stream. For UDP, each Read and
// Write on conn consumes or produces a single datagram.
type Handler func(network, address string, conn *Conn)

type outboundFrame struct {
	data      []byte
	buffer    *packetBuffer
	path      *udpPath // nil lets the scheduler choose at send time
	stream    *mux     // only for numbered stream packets
	cost      int
	reports   uint16
	sealed    bool
	filler    bool
	measuring bool
	witness   bool // one of the final questions on a stalled flow
}

type session struct {
	mu        sync.Mutex
	inbox     packetInbox
	buffers   packetBuffers
	config    Config
	identity  *credentials
	line      rateLine
	local     net.Addr
	handler   Handler
	server    *Server
	plan      *pathPlan
	workers   sync.WaitGroup
	writers   sync.WaitGroup
	writable  signal
	schedule  chan struct{}
	closeOnce sync.Once
	done      chan struct{}
	stopped   chan struct{}
	closed    error
	ending    bool
	farewell  *farewell

	muxes      map[uint32]*mux
	previous   learnedPaths
	tune       prefixTrial
	drain      *drainingLink
	lastToken  uint32
	tokenUntil time.Time
	linkState
}

// A new authenticated link can carry the same streams. Their lifetime,
// lock and flow-control state belong to the session above.
type linkState struct {
	linkSerial uint64 // server-local registration order
	serverAddr netip.AddrPort
	sites      [maxPaths]string
	siteIndex  int
	rest       restingFlows
	returning  [maxPaths][]netip.AddrPort
	credits    [maxPaths]uint16
	greeting   int
	wire       *wire
	out        chan outboundFrame
	remote     net.Addr
	datagrams
	paths [maxPaths]*udpPath
	pathSet
	streamWaiting       bool
	lastRead, lastSweep time.Time
	reportInterval      time.Duration
	peerOffset          time.Duration // peer's report clock relative to epoch, shared by all paths
	lastReports         uint16
	seen, owed          uint16
	tellAt              time.Time
	declared            map[byte]uint16
	declarations        [lastDeclaration + 1]*declaration
	cal                 calibration
	baseMTU             int
	peerMTU             int
	pathMTU             int
	warming             bool
	savedPaths          [maxPaths]*pathHint
	avoidLow, avoidHigh int
	kem                 *kemExchange
}

func newSession(w *wire, c Config, local, remote net.Addr) *session {
	now := time.Now()
	mtu := c.MTU
	if ip := addrPort(remote).Addr(); w.client && ip.IsValid() {
		// All paths share a packet size, including any IPv6 alternates.
		six := ip.Is6()
		for _, addr := range c.Also {
			six = six || addr.Addr().Unmap().Is6()
		}
		if six {
			mtu -= ipv6HeaderSize - ipv4HeaderSize
		}
	}
	first := newPath(0, remote, mtu, now)
	first.warmup = w.initialShortPackets()
	first.rx.epoch = now
	every := reportEvery
	if c.Autotune > 0 || c.CC {
		every = fastReportInterval
	}
	if c.Idle == 0 {
		c.Idle = idleTimeout
	}
	var udp datagrams
	udp.order.depth = uint32(c.ReorderDepth)
	udp.order.hold = c.ReorderHold
	if c.FEC && w.caps&capAlong != 0 {
		udp.along = &slidingFEC{}
	} else if c.FEC {
		size := c.FECGen
		if w.caps&capShort != 0 {
			size = min(size, maxShortFECGroup)
		}
		udp.group = &groupFEC{size: size, interval: c.FECFlush, redundancy: min(size, max(1, c.FECMin))}
		udp.group.feedback.calm.threshold = uint64(min(3/c.FECTarget, float64(1<<54))) + 1
		if !c.DisableHARQ {
			udp.group.history = &repairHistory{tokens: maxRepairTokens}
		}
	}
	s := &session{
		config:   c,
		buffers:  packetBuffers{limit: c.limits().conn / 8},
		identity: w.credentials,
		local:    local,
		schedule: make(chan struct{}, 1),
		done:     make(chan struct{}),
		stopped:  make(chan struct{}),
		muxes:    make(map[uint32]*mux),
		linkState: linkState{
			wire:     w,
			out:      make(chan outboundFrame, 512),
			baseMTU:  mtu,
			avoidLow: c.low, avoidHigh: c.high,
			datagrams:      udp,
			remote:         remote,
			lastRead:       now,
			paths:          [maxPaths]*udpPath{first},
			pathSet:        pathSet{activePaths: 1, epoch: now, lastKeep: now, wantReports: every},
			lastSweep:      now,
			reportInterval: reportEvery,
			declared:       make(map[byte]uint16),
		},
	}
	if first.warmup != 0 {
		s.updateMTU()
	}
	return s
}

func (s *session) negotiatedMTU() int {
	mtu := s.baseMTU
	if s.peerMTU > 0 && s.peerMTU < mtu {
		mtu = s.peerMTU
	}
	return mtu
}

func (s *session) maxWireSize() int {
	mtu := s.negotiatedMTU()
	if s.wire.mode == quic && s.wire.client {
		mtu = min(mtu, initialSize)
	}
	return mtu
}

// An existing symbol can still arrive above the temporary QUIC size
// used to start a new flow. Only the measured limit rules out a repair.
func (s *session) deliveryMTU() int {
	mtu := s.negotiatedMTU()
	if s.pathMTU > 0 {
		mtu = min(mtu, s.pathMTU)
	}
	return mtu
}

func (s *session) wireSize() int {
	mtu := s.deliveryMTU()
	if s.warming || s.wire.mode == quic && s.wire.client {
		mtu = min(mtu, initialSize)
	}
	return mtu
}

func (s *session) payloadLimit() int {
	mtu := s.wireSize()
	if s.avoidLow >= mtuFloor && s.avoidLow <= mtu && s.avoidHigh >= mtu {
		mtu = s.avoidLow - 1
	}
	return mtu - s.wire.overhead()
}

func (s *session) emit(p []byte) bool {
	return s.emitOn(nil, p)
}

func (s *session) emitOn(path *udpPath, p []byte) bool {
	return s.enqueue(outboundFrame{data: p, path: path, filler: !carriesTraffic(p[0] & frameTypeMask)})
}

func (s *session) enqueue(frame outboundFrame) bool {
	if s.closed != nil {
		return false
	}
	select {
	case s.out <- frame:
		s.reschedule()
		return true
	default:
		return false
	}
}

func (s *session) queueSealed(p []byte) {
	s.enqueue(outboundFrame{data: p, sealed: true, path: s.paths[0]})
}

func (s *session) shutdown(err error) {
	if s.closed != nil {
		return
	}
	s.closed = err
	s.inbox.bind(nil)
	s.buffers = packetBuffers{}
	s.finishDrain()
	if s.plan != nil {
		s.stopPlan()
	}
	close(s.done)
	for _, m := range s.muxes {
		m.stop(err)
	}
	s.writable.wake()
}

func (s *session) close(err error) {
	s.mu.Lock()
	s.shutdown(err)
	s.mu.Unlock()
	s.releaseSockets()
}

func (s *session) releaseSockets() {
	if s.plan == nil {
		return
	}
	s.closeOnce.Do(func() {
		s.mu.Lock()
		paths := s.paths
		s.mu.Unlock()
		for _, p := range paths {
			if p != nil {
				_ = p.conn.Close()
			}
		}
	})
}

// A new stream, a gap in an acknowledgement or a delayed report can move
// the next deadline forward. Idle sessions need only the one-second sweep.
func (s *session) reschedule() {
	select {
	case s.schedule <- struct{}{}:
	default:
	}
}

const (
	receiveTurn = 64
	sendLimit   = 1024
)

func (s *session) run() {
	defer close(s.stopped)
	defer s.workers.Wait()
	defer s.finishClose()
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	timer.Stop()
	streamsFirst := false
	for {
		s.mu.Lock()
		s.processPackets()
		now := time.Now()
		next := now.Add(s.tick(now))
		if s.closed != nil {
			s.mu.Unlock()
			return
		}
		if d := s.drain; d != nil {
			s.dispatch(d.old)
		}
		// Alternate priority under sustained load so neither datagrams
		// nor reliable streams can monopolize the available writers.
		if !streamsFirst {
			s.dispatch(s)
		}
		s.streamWaiting = false
		for _, m := range s.muxes {
			if s.resting(now) || s.activePaths == 0 {
				break
			}
			turn := m.startTurn(now)
			for i := 0; i < sendLimit; i++ {
				frame := turn.nextFrame(now, &next)
				if frame.data == nil {
					break
				}
				s.queueFrame(frame.path, frame)
				now = time.Now()
			}
			if turn != nil {
				m.measureRate(now, turn.selected)
			}
		}
		if streamsFirst {
			s.dispatch(s)
		}
		if len(s.cal.answer.sizes) > 0 {
			s.sendProbes()
		}
		streamsFirst = !streamsFirst && len(s.out) > 0
		s.mu.Unlock()
		timer.Reset(time.Until(next))
		select {
		case <-timer.C:
			continue
		case <-s.done:
			return
		case <-s.schedule:
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
	}
}

// A path-specific probe can wait for its writer without blocking traffic
// for another path. Keep deferred frames in their original order.
func (s *session) dispatch(link *session) {
	n := len(link.out)
	for i := 0; i < n; i++ {
		frame := <-link.out
		p := frame.path
		if p != nil && link.paths[p.id] != p {
			continue
		}
		if p == nil {
			p = link.pickPath()
			if p == nil && frame.filler {
				// Credit reserves room for reports and declarations.
				p = link.paths[link.steady]
			}
		}
		if p == nil || p.full() || !frame.filler && p.spent() {
			link.out <- frame
			continue
		}
		if !frame.sealed && !frame.filler {
			frame.cost = len(frame.data) + link.wire.sealedOverhead()
		}
		s.queueFrame(p, frame)
	}
	if len(link.out) < n {
		link.writable.wake()
	}
}

// Seal and start delivery measurements as the writer takes a batch.
// This excludes time in the queue but includes earlier writes in the batch.
func (s *session) prepare(dst []byte, p *udpPath, frame outboundFrame) []byte {
	if frame.sealed {
		return frame.data
	}
	if s.closed != nil {
		return nil
	}
	now := time.Now()
	b := s.attachFields(frame.data, p, frame.reports, now)
	if len(b) == 1 && b[0] == frameNone {
		// Other traffic has already carried everything due.
		return nil
	}
	kind := b[0] & frameTypeMask
	request := kind != frameNone || b[0]&flagWantReport != 0
	n := s.wire.keys.seq[p.id].Load()
	var err error
	if kind != frameProbe {
		if kind == frameNone {
			b = s.padTo(b, s.greetingSize(p))
		}
		b = s.pad(b)
	}
	w := s.outgoingWire(b)
	b, err = w.sealOn(dst, p.id, b)
	if err != nil {
		s.shutdown(err)
		return nil
	}
	if w.mode == quic && w.client {
		p.flowAt = now
		if p.flow != [quicCIDSize]byte{} {
			copy(b[1:quicClientHeaderSize], p.flow[:])
		}
	}
	if m := frame.stream; m != nil && m.session == s && m.err == nil {
		m.sentPacket(now)
	}
	if frame.measuring {
		p.mtu.sent(n, len(b))
	}
	size := len(b) - w.prefixSize()
	if p.warmup != 0 && size >= quicLargePacket {
		p.warmup--
		if p.warmup == 0 {
			s.updateMTU()
		}
	}
	stream := kind == frameStream || kind == frameShortStream
	p.tx.sent(n, size, now.Sub(s.epoch), now, stream, frame.filler)
	if frame.witness && p.renew != nil && p.renew.test != nil {
		p.renew.test.sent = append(p.renew.test.sent, n)
		s.reschedule()
	}
	if p.budget.credit != 0 {
		s.reschedule()
	}
	if s.along != nil && !s.along.encoder.last.IsZero() {
		d := &s.along.paths[p.id]
		if *d == nil {
			*d = &datagramLoss{}
		}
		(*d).send(n, now)
		if frame.measuring {
			// A size probe can be lost by design. Start the FEC loss
			// sample after it, using the actual send order on this path.
			(*d).through = n
		}
	}
	if kind == frameKeepalive {
		p.probeQueued = false
	}
	if request {
		s.noteSend(p, now, size, frame.data[0]&flagWantReport != 0)
	}
	if carriesTraffic(kind) && !frame.filler {
		p.budget.active = true
		if s.plan != nil {
			s.plan.lastSent = now
		}
		p.lastSent = now
		s.countAwake(size)
		s.traffic(now)
	}
	return b
}

func carriesTraffic(kind byte) bool {
	switch kind {
	case frameStream, frameShortStream, frameData, frameShortData, frameFragment, frameSource, frameRepair,
		frameFECData, frameShortFECData, frameFECRepair, frameShortFECRepair:
		return true
	}
	return false
}

func (s *session) tick(now time.Time) time.Duration {
	if s.closed != nil {
		return time.Second
	}
	wait := s.config.Idle
	if s.waitsForPeer() {
		wait = sessionLifetime
	}
	if now.Sub(s.lastRead) > wait {
		s.shutdown(errSessionClosed)
		return time.Second
	}
	sweep := now.Sub(s.lastSweep) >= time.Second
	if sweep {
		s.lastSweep = now
		s.trimBuffers(now)
		s.datagrams.expire(now)
		if s.wire.caps&capWaits == 0 && now.Sub(s.lastRead) > idleTimeout {
			for _, m := range s.muxes {
				m.terminate(errSessionClosed)
			}
		}
	}
	if s.kem != nil && s.wire.keys.phase == 0 {
		if now.Sub(s.kem.start) > handshakeTimeout {
			s.shutdown(errSessionClosed)
		}
		return time.Second
	}
	next := s.rotate(now, s.lastSweep.Add(time.Second))
	next = s.tendFlows(now, next)
	if s.resting(now) {
		if sweep {
			for _, m := range s.muxes {
				m.expire(now)
			}
		}
		return time.Second
	}
	if s.plan != nil && s.activePaths == 0 && s.rest.pending != 0 {
		if s.plan.gone || s.plan.hop.requested {
			next = s.renewLink(now, next)
		}
		return max(time.Millisecond, next.Sub(now))
	}
	if s.farewell != nil {
		next = earlier(next, s.sendGone(now, func(p *udpPath, data []byte) {
			s.enqueue(outboundFrame{path: p, data: data, filler: true})
		}))
	}
	next = s.retryDeclarations(now, next)
	next = s.drainDue(now, next)
	next = s.autotune(now, next)
	next = s.maintainPaths(now, next)
	next = s.maintainMTU(now, next)
	next = s.calibrate(now, next)
	if s.along != nil {
		next = s.along.encoder.flush(s, now, next)
		next = s.along.decoder.requestMore(s, now, next)
	}
	if s.group != nil {
		next = s.maintainGroups(now, next)
		next = s.group.flush(s, now, next)
	}
	s.order.release(now, s.deliverDatagram)
	next = earlier(next, s.order.due)
	for _, m := range s.muxes {
		m.processInput(now)
		if m.err != nil {
			continue
		}
		if sweep {
			m.expire(now)
		}
		m.updateCredit(now)
		if due := m.rx.deadline(); !due.IsZero() && !now.Before(due) && m.rx.settle(now, m.rx.trip) {
			m.rx.pending++
			m.rx.immediate = true
		}
		if !m.rx.ackAt.IsZero() && !now.Before(m.rx.ackAt) {
			m.rx.immediate = true
		}
		next = earlier(next, m.rx.deadline())
		if !m.rx.immediate {
			next = earlier(next, m.rx.ackAt)
		}
		next = m.timers(now, next)
	}
	if !now.Before(next) {
		return time.Millisecond
	}
	return next.Sub(now)
}

func (s *session) receive(b []byte, remote net.Addr, listener net.PacketConn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed != nil {
		return false
	}
	now := time.Now()
	plain, path, n, fresh := s.wire.open(b)
	if plain == nil {
		if s.drain != nil && s.receiveLate(b, now) {
			return true
		}
		if s.kem != nil {
			return s.handleKEM(b)
		}
		return false
	}
	if s.kem != nil && s.wire.keys.phase == 0 {
		return s.processKEM(plain)
	}
	s.kem = nil
	// This first packet bypassed the inbox. Subsequent stream packets
	// already run in the session loop and need no second wake-up.
	s.reschedule()
	return s.receivePacket(receivedPacket{plain: plain, path: path, number: n, fresh: fresh, remote: remote, at: now}, listener)
}

func (s *session) receivePacket(packet receivedPacket, listener net.PacketConn) bool {
	plain, path, n := packet.plain, packet.path, packet.number
	fresh, remote, now := packet.fresh, packet.remote, packet.at
	p := s.paths[path]
	if fresh && listener != nil && (p == nil || p.conn != listener || !sameAddr(p.remote, remote)) {
		p = s.acceptPath(path, remote, listener, now)
		if path == 0 {
			s.remote = remote
		}
	}
	if p == nil {
		return false
	}
	if s.server != nil && s.handshakeRTT == 0 {
		s.handshakeRTT = now.Sub(s.epoch)
		p.tx.rtt, p.tx.deviation = s.handshakeRTT, s.handshakeRTT/2
		if s.config.CC || s.config.Autotune > 0 {
			s.requestReports()
		}
	}
	if s.resting(now) {
		for _, m := range s.muxes {
			if len(m.streams) != 0 {
				m.astray(now)
			}
		}
		s.reschedule()
	}
	s.lastRead = now
	if s.wire.mode == quic && s.wire.client {
		p.flowAt = now
	}
	s.doubt &^= 1 << path
	stats := &p.rx
	ahead := uint64(1)
	if stats.packets > 0 {
		previous := stats.counter & (numberLimit - 1)
		ahead = n - min(n, previous)
	}
	size := len(plain) + s.wire.sealedOverhead()
	stats.add(s.wire.keys.phase|uint64(path)<<packetNumberBits|n, size, now)
	if size >= thirdsSize {
		s.noteLargePacket(p, thirdsReceived)
	}
	kind := plain[0] & frameTypeMask
	if kind == frameProbe && s.wire.caps&capProbed != 0 || kind == frameSource || kind == frameRepair {
		stats.probed = true
	}
	body, fields, ok := splitFrame(plain)
	if !ok {
		return true
	}
	traffic := carriesTraffic(kind)
	if kind == frameStream || kind == frameShortStream {
		traffic = streamTraffic(kind, body)
	}
	if traffic {
		p.budget.active = true
		p.lastData = now
		s.traffic(now)
	}
	if s.group != nil {
		f := &s.group.feedback
		if !f.watched && (s.limit > 0 || s.openPaths()&^1 != 0) {
			f.got, f.total, f.watched = 0, 0, true
		}
		f.packet(p, ahead, now.Sub(p.lastData) < busyFor, now)
		if !f.watched {
			f.got, f.total = stats.packets, (stats.counter&(numberLimit-1))+1
		}
		if p.gaps.missing != 0 {
			s.reschedule()
		}
	}
	s.receiveFields(p, plain[0], body, fields, now)
	if s.plan != nil && s.plan.renew != nil && s.answeredAgain(s.plan.renew, now) {
		s.plan.renew.cancel()
	}
	if carriesTraffic(kind) {
		s.countAwake(len(plain))
		if s.server != nil && s.declarations[fieldReportInterval] == nil {
			s.requestReports()
		}
	}
	switch kind {
	case frameKeepalive:
		if len(body) >= 2 && body[0] == keepOver {
			if s.plan != nil {
				s.plan.gone, s.plan.anew = true, body[1] == keepAnew
				s.plan.retry = time.Time{}
				s.reschedule()
			} else {
				s.shutdown(errSessionClosed)
			}
		}
	case frameProbeRequest:
		s.probes(p, body)
	case frameProbe:
		s.receivedProbe(body)
	case frameStream, frameShortStream:
		s.receiveStream(path, kind, body, now, packet.buffer)
	case frameData, frameShortData, frameFragment:
		if s.wire.caps&capDatagramPacket != 0 {
			s.receiveData(kind, body, now)
		}
	case frameFECData, frameFECRepair, frameShortFECData, frameShortFECRepair:
		if s.wire.caps&capDatagramPacket != 0 {
			s.receiveFEC(kind, body, now)
		}
	case frameSource, frameRepair:
		if s.along != nil && s.wire.caps&capDatagramPacket != 0 {
			s.receiveProtected(kind, body, now)
		}
	case frameNack:
		s.answerNack(body, now)
	}
	return true
}

func (s *session) receiveStream(path, kind byte, b []byte, now time.Time, buf *packetBuffer) {
	r := cursor{b: b}
	var token uint32
	var data []byte
	if kind == frameShortStream {
		short := r.u8()
		found := false
		for k := range s.muxes {
			if byte(k) == short {
				if found {
					return
				}
				token, found = k, true
			}
		}
		if !found {
			return
		}
		data = r.b
	} else {
		size := r.u16()
		token = r.u32()
		data = r.take(size)
	}
	if r.bad {
		return
	}
	p, ok := parseStreamPacket(data)
	if !ok {
		return
	}
	p.path, p.buffer = path, buf
	m := s.muxes[token]
	if m == nil {
		if s.wire.client || p.gone || token == s.lastToken && now.Before(s.tokenUntil) {
			return
		}
		if s.continueStream(token, p, now) {
			return
		}
		if p.base != 1 {
			gone := s.goneFrame(token)
			s.enqueue(outboundFrame{data: gone, path: s.paths[path], filler: true})
			return
		}
		for _, previous := range s.muxes {
			previous.stop(errSessionClosed)
		}
		m = s.newMux(token)
		if token == s.earlyToken {
			for _, data := range s.early {
				s.deliverDatagram(data)
			}
		}
		s.earlyToken, s.early = 0, nil
	}
	// A packet draining from the previous link still carries stream data,
	// but only a reply on this link permits the short token here.
	if m.session == s {
		m.peerKnows = true
	}
	m.queueInput(p)
}
