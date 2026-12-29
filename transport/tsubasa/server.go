package tsubasa

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mlkem"
)

const (
	maxSessions    = 4096
	maxHandshakes  = 512
	replayLifetime = 2 * clockSkew * time.Second
)

// All sockets served by the same Server accept the same sessions. A reply
// leaves via the socket on which its path was last authenticated.
type Server struct {
	config    Config
	keys      *credentials
	handler   Handler
	users     atomic.Pointer[userKeys]
	usersMu   sync.Mutex
	trials    trialBudget
	line      rateLine
	ticket    int
	observers map[string]*siteObserver
	visitors  map[string]*siteFlow
	siteWG    sync.WaitGroup
	firstSite string

	// Initials on different ports can be pieces of the same handshake.
	// Established traffic needs only a read lock for the session lookup.
	handshakeMu sync.Mutex
	closing     bool
	handshakes  map[[x25519KeySize]byte]*partialHandshake
	initials    map[string]*quicRequest
	issued      map[[quicCIDSize]byte]time.Time
	lastSweep   time.Time
	mu          sync.RWMutex
	used        map[[x25519KeySize]byte]time.Time
	linkSerial  uint64
	sessions    map[uint32]*session
	streams     map[streamKey]*mux
	listeners   map[*endpoint]uint16
}

func NewServer(config Config, handler Handler) (*Server, error) {
	if err := config.Validate(); err != nil {
		return nil, err
	}
	if handler == nil {
		return nil, errors.New("tsubasa: missing stream handler")
	}
	if config.ConnWindow == 0 {
		config.ConnWindow = 64 << 20
	}
	s := &Server{config: config, handler: handler, used: make(map[[x25519KeySize]byte]time.Time)}
	if config.Password != "" {
		s.keys = derive(config.Password)
	}
	if len(config.Users)+len(config.Peers) != 0 {
		s.users.Store(buildUsers(nil, config.Users, config.Refuse, config.Peers))
		s.config.Users = nil
		s.config.Refuse = nil
		s.config.Peers = nil
	}
	return s, nil
}

func (s *Server) reserve(pub []byte, now time.Time) bool {
	var key [x25519KeySize]byte
	copy(key[:], pub)
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.used) >= 65536 || now.Before(s.used[key]) {
		return false
	}
	s.used[key] = now.Add(replayLifetime)
	return true
}

type partialHandshake struct {
	identity *credentials
	host     string
	mode     wireMode
	caps     uint64
	created  time.Time
	input    pieces
	reply    *response
	parts    [][]byte
	sent     int
}

type endpoint struct {
	*Server
	pc     net.PacketConn
	known  map[netip.AddrPort]*credentials
	roster *userKeys
	closed atomic.Bool
}

func addrPort(addr net.Addr) netip.AddrPort {
	if a, ok := addr.(interface{ AddrPort() netip.AddrPort }); ok {
		p := a.AddrPort()
		return netip.AddrPortFrom(p.Addr().Unmap(), p.Port())
	}
	if addr == nil {
		return netip.AddrPort{}
	}
	a, _ := netip.ParseAddrPort(addr.String())
	return a
}

func (s *Server) lookup(id uint32, mode wireMode) *session {
	s.mu.RLock()
	defer s.mu.RUnlock()
	link := s.sessions[id]
	if link != nil && (link.wire.id != id || link.wire.mode == mode || mode == obfuscated && link.wire.mode == tlsPrefix) {
		return link
	}
	return nil
}

type streamKey struct {
	identity *credentials
	token    uint32
}

func (s *Server) streamOwner(identity *credentials, token uint32) *session {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if m := s.streams[streamKey{identity, token}]; m != nil {
		return m.session
	}
	return nil
}

func (s *Server) ports(first uint16) []uint16 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ports := make([]uint16, 0, len(s.listeners))
	for _, port := range s.listeners {
		if port != 0 {
			ports = append(ports, port)
		}
	}
	sort.Slice(ports, func(i, j int) bool {
		if ports[i] == first || ports[j] == first {
			return ports[j] != first
		}
		return ports[i] < ports[j]
	})
	distinct := ports[:0]
	for _, port := range ports {
		if len(distinct) == 0 || distinct[len(distinct)-1] != port {
			distinct = append(distinct, port)
			if len(distinct) == maxPorts {
				break
			}
		}
	}
	return distinct
}

// register serializes changes to the set of listening ports with handshakes,
// never holding the session table lock while entering a session.
func (e *endpoint) register(open bool) {
	e.handshakeMu.Lock()
	e.mu.Lock()
	if open {
		if e.listeners == nil {
			e.startSites()
			e.listeners = make(map[*endpoint]uint16)
			e.sessions = make(map[uint32]*session)
			e.handshakes = make(map[[x25519KeySize]byte]*partialHandshake)
			e.initials = make(map[string]*quicRequest)
			e.issued = make(map[[quicCIDSize]byte]time.Time)
		}
		e.listeners[e] = addrPort(e.pc.LocalAddr()).Port()
	} else {
		e.closed.Store(true)
		delete(e.listeners, e)
	}
	last := len(e.listeners) == 0
	var removed net.PacketConn
	if !open {
		removed = e.pc
	}
	sessions := make([]*session, 0, len(e.sessions))
	for _, s := range e.sessions {
		sessions = append(sessions, s)
	}
	if last {
		e.listeners, e.sessions, e.handshakes = nil, nil, nil
		e.initials, e.issued = nil, nil
	}
	e.mu.Unlock()
	if last {
		e.stopSites()
	}
	for _, s := range sessions {
		if last {
			s.close(net.ErrClosed)
		} else {
			s.updatePorts(removed)
		}
	}
	e.handshakeMu.Unlock()
	if last {
		for _, s := range sessions {
			<-s.stopped
		}
	}
}

func (s *Server) Serve(pc net.PacketConn) error {
	SetUDPBuffers(pc)
	e := &endpoint{Server: s, pc: pc}
	e.register(true)
	defer e.register(false)
	buf := make([]byte, maxPacketSize)
	var next time.Time
	for {
		if now := time.Now(); !now.Before(next) {
			e.sweep(now)
			next = time.Now().Add(time.Second)
			if err := pc.SetReadDeadline(next); err != nil {
				return err
			}
		}
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if timeout(err) || tooLarge(err) {
				continue
			}
			return err
		}
		e.handle(buf[:n], addr)
	}
}

func (e *endpoint) sweep(now time.Time) {
	if users := e.users.Load(); e.roster != users {
		e.roster = users
		for addr, key := range e.known {
			if !e.accepts(key) {
				delete(e.known, addr)
			}
		}
	}
	e.handshakeMu.Lock()
	defer e.handshakeMu.Unlock()
	if now.Sub(e.lastSweep) < time.Second {
		return
	}
	e.lastSweep = now
	e.sweepInitials(now, false)
	e.mu.Lock()
	changed := false
	for id, s := range e.sessions {
		select {
		case <-s.stopped:
			delete(e.sessions, id)
			changed = true
		default:
		}
	}
	if changed {
		e.refreshSites()
	}
	for k, h := range e.handshakes {
		if now.Sub(h.created) > 2*handshakeTimeout {
			delete(e.handshakes, k)
		}
	}
	for key, until := range e.used {
		if !now.Before(until) {
			delete(e.used, key)
		}
	}
	e.mu.Unlock()
	e.trimResting(now, false)
}

// Keep the shared socket reading while a session encodes or recovers
// a stripe. Only authenticated packets of an established link can queue.
// The session lock may be followed by the inbox lock, never the reverse.
type serverInbox struct {
	mu      sync.Mutex
	wire    *wire
	limit   uint64
	waiting []receivedPacket
	bytes   uint64

	// The session takes a whole slice, then processes up to receiveTurn
	// packets at a time without holding the inbox lock.
	batch []receivedPacket
	next  int
}

type receivedPacket struct {
	wire   *wire
	from   *endpoint
	remote net.Addr
	at     time.Time
	plain  []byte
	number uint64
	path   byte
	fresh  bool
}

// Bind after the first stream confirms the link and on migration. Queued
// packets retain their original link until it finishes draining.
func (q *serverInbox) bind(m *mux) {
	q.mu.Lock()
	if m == nil {
		q.wire = nil
		q.waiting, q.batch = nil, nil
		q.bytes, q.next = 0, 0
	} else {
		q.wire, q.limit = m.wire, m.limits.conn
	}
	q.mu.Unlock()
}

func (q *serverInbox) rest() {
	q.mu.Lock()
	if len(q.waiting) == 0 && q.next == len(q.batch) {
		q.waiting, q.batch = nil, nil
		q.next = 0
	}
	q.mu.Unlock()
}

func (e *endpoint) receive(s *session, id uint32, b []byte, remote net.Addr) bool {
	q := &s.inbox
	q.mu.Lock()
	if q.wire == nil || q.wire.id != id {
		q.mu.Unlock()
		// Handshakes and packets from the draining link need the session.
		return s.receive(b, remote, e.pc)
	}
	defer q.mu.Unlock()
	now := time.Now()
	plain, path, n, fresh := q.wire.open(b)
	if plain == nil {
		return false
	}
	// A fixed packet count can turn a burst inside the advertised window
	// into loss and more repairs. Also bound the number of tiny packets.
	if q.bytes+uint64(len(plain)) > q.limit || len(q.waiting) >= receiveSpan {
		return true
	}
	q.waiting = append(q.waiting, receivedPacket{
		wire: q.wire, from: e, remote: remote, at: now,
		plain: plain, number: n, path: path, fresh: fresh,
	})
	q.bytes += uint64(len(plain))
	if len(q.waiting) == 1 {
		s.reschedule()
	}
	return true
}

func (s *session) processPackets() {
	q := &s.inbox
	for i := 0; i < receiveTurn && s.closed == nil; i++ {
		if q.next == len(q.batch) {
			q.mu.Lock()
			q.batch, q.waiting = q.waiting, q.batch[:0]
			q.bytes, q.next = 0, 0
			q.mu.Unlock()
			if len(q.batch) == 0 {
				return
			}
		}
		p := q.batch[q.next]
		q.batch[q.next] = receivedPacket{}
		q.next++
		if p.from.closed.Load() {
			continue
		}
		if p.wire == s.wire {
			s.receivePacket(p.plain, p.path, p.number, p.fresh, p.remote, p.from.pc, p.at)
		} else if d := s.drain; d != nil && p.wire == d.old.wire {
			s.latePacket(p.plain, p.path, p.at)
		}
	}
	s.reschedule()
}

func (e *endpoint) deliver(id uint32, mode wireMode, keys *credentials, b []byte, addr net.Addr) bool {
	s := e.lookup(id, mode)
	return s != nil && s.identity == keys && e.receive(s, id, b, addr)
}

func (e *endpoint) handle(b []byte, addr net.Addr) {
	if len(b) >= shortWireHeaderSize+gcmTagSize {
		id := be.Uint32(b)
		if s := e.lookup(id, raw); s != nil && e.accepts(s.identity) && e.receive(s, id, b, addr) {
			return
		}
		if b[0]&quicLongTypeMask == initialPacket && be.Uint32(b[1:]) == quicVersion {
			e.handleInitial(b, addr)
			return
		}
		key, _ := e.tryKeys(addr, time.Time{}, func(keys *credentials) bool {
			return e.handleMasked(keys, b, addr) ||
				len(b) >= minHello && len(b) <= maxHello+longPrefixSize && e.handleNative(keys, b, addr)
		})
		if key != nil {
			return
		}
	}
	if e.config.DialLookSite != nil {
		if len(b) > 0 && b[0]&quicLongBit != 0 {
			e.handleInitial(b, addr)
		} else {
			e.forwardSite(addr, "", false, b)
		}
	}
}

func (e *endpoint) handleMasked(keys *credentials, b []byte, addr net.Addr) bool {
	var header [wireHeaderSize]byte
	skip := quicClientHeaderSize
	if earlyQUIC(b) {
		skip = earlyHeader
	}
	if skip == earlyHeader || b[0]&quicHeaderMask == quicFixedBit {
		for _, h := range []int{shortWireHeaderSize, wireHeaderSize} {
			if len(b) < skip+h+minSealedSize {
				continue
			}
			keys.maskHeader(quic, header[:h], b[skip:skip+h], b[skip+h:])
			if e.deliver(be.Uint32(header[:]), quic, keys, b, addr) {
				return true
			}
		}
	}
	p := b
	if hasPrefix(p) {
		p = p[tlsPrefixSize:]
	}
	if len(p) >= shortWireHeaderSize+minSealedSize {
		h := shortWireHeaderSize
		keys.maskHeader(obfuscated, header[:h], p[:h], p[h:])
		if e.deliver(be.Uint32(header[:]), obfuscated, keys, b, addr) {
			return true
		}
	}
	if len(b) >= longPrefixSize+wireHeaderSize+minSealedSize {
		nonce, payload := b[tlsPrefixSize:longPrefixSize], b[longPrefixSize:]
		keys.cryptLong(header[:sessionIDSize], payload[:sessionIDSize], nonce)
		if e.deliver(be.Uint32(header[:]), obfuscated, keys, b, addr) {
			return true
		}
	}
	return false
}

func hostOf(addr net.Addr) string {
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String()
	}
	return host
}

func (s *Server) full() bool {
	s.mu.RLock()
	full := len(s.sessions) >= maxSessions
	s.mu.RUnlock()
	if full {
		s.trimResting(time.Now(), true)
		s.mu.RLock()
		full = len(s.sessions) >= maxSessions
		s.mu.RUnlock()
	}
	return full
}

func (e *endpoint) sessionID() uint32 {
	e.mu.RLock()
	defer e.mu.RUnlock()
	for {
		id := randomID()
		if e.sessions[id] == nil {
			return id
		}
	}
}

func (e *endpoint) start(w *wire, addr net.Addr) *session {
	s := newSession(w, e.config, e.pc.LocalAddr(), addr)
	s.handler = e.handler
	s.server = e.Server
	if w.mode == quic {
		if e.ticket == 0 {
			e.ticket = 250 + int(randomID()%250)
		}
		s.greeting = e.ticket
	}
	s.paths[0].listener = e.pc
	if w.chain != nil {
		s.kem = &kemExchange{start: time.Now()}
	}
	e.mu.Lock()
	// Two handshakes can finish in the same clock tick. Order links by
	// registration so only a newer link can take over existing streams.
	e.linkSerial++
	s.linkSerial = e.linkSerial
	e.sessions[w.id] = s
	e.mu.Unlock()
	go s.run()
	return s
}

func (e *endpoint) handleNative(keys *credentials, b []byte, addr net.Addr) bool {
	mode, pub, h, err := keys.nativeRequest(b)
	if (err == nil || err == errVersion) && keys.refuse != "" {
		e.notifyRefusal(keys, addr)
		return true
	}
	if mode == obfuscated || mode == tlsPrefix {
		mode = obfuscated
		if e.config.ObfsPrefix == "tls" {
			mode = tlsPrefix
		}
	}
	if err == errVersion && e.accepts(keys) && e.reserve(pub, time.Now()) {
		r := keys.refusal(mode, pub)
		p := handshakePacket(r.aead, r.pub, r.fields, nil, 0)
		_, _ = e.pc.WriteTo(keys.wrapLong(mode, p), addr)
		return true
	}
	if err != nil || h.caps&capStream == 0 || len(h.path) > 0 {
		return false
	}
	for _, p := range e.nativeReplies(keys, mode, pub, h, addr) {
		_, _ = e.pc.WriteTo(p, addr)
	}
	return true
}

func (e *endpoint) nativeReplies(keys *credentials, mode wireMode, pub []byte, h hello, addr net.Addr) (packets [][]byte) {
	e.handshakeMu.Lock()
	defer e.handshakeMu.Unlock()
	if e.closing || !e.accepts(keys) {
		return
	}
	var key [x25519KeySize]byte
	copy(key[:], pub)
	now := time.Now()
	if h.piece == nil {
		if e.full() || !e.reserve(pub, now) {
			return
		}
		reply, err := keys.respond(mode, pub, nil, h, e.sessionID(), e.config.capabilities())
		if err != nil {
			return
		}
		e.start(reply.wire, addr)
		p := handshakePacket(reply.aead, reply.pub, reply.fields, nil, 0)
		return [][]byte{keys.wrapLong(mode, p)}
	}
	if h.caps&capPQ == 0 {
		return
	}
	hs := e.handshakes[key]
	if hs == nil {
		if len(e.handshakes) >= maxHandshakes || e.full() {
			return
		}
		hs = &partialHandshake{identity: keys, host: hostOf(addr), mode: mode, caps: h.caps, created: now}
		if !hs.input.collect(h.piece, mlkem.EncapsulationKeySize768) || !e.reserve(pub, now) {
			return
		}
		e.handshakes[key] = hs
	} else if hs.identity != keys || hs.host != hostOf(addr) || mode != hs.mode || hs.caps != h.caps ||
		!hs.input.collect(h.piece, mlkem.EncapsulationKeySize768) {
		return
	}
	count := 1
	if hs.reply == nil {
		ek := hs.input.join(mlkem.EncapsulationKeySize768)
		if ek == nil || e.full() {
			return
		}
		reply, err := keys.respond(mode, bytes.Clone(pub), ek, h, e.sessionID(), e.config.capabilities())
		if err != nil {
			return
		}
		hs.reply = reply
		count = len(hs.input.data)
		hs.parts = splitSymbols(reply.ct, count)
		e.start(reply.wire, addr)
	}
	r := hs.reply
	for i := 0; i < count && hs.sent < helloPartLimit; i++ {
		p := handshakePacket(r.aead, r.pub, r.fields, hs.parts, hs.sent)
		hs.sent++
		packets = append(packets, keys.wrapLong(mode, p))
	}
	return packets
}
