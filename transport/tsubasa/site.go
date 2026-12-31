package tsubasa

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sort"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/common/contextutils"
)

const (
	maxSiteFlows   = 1024
	maxSiteHeld    = 64 << 10
	maxSiteIDs     = 4
	minSiteCIDSize = 8 // minimum length for a connection ID learned from a site
	siteIdle       = 30 * time.Second
	maxSiteErrors  = 16
	maxSiteFlight  = 9000
)

type sitePacket struct {
	data []byte
	pc   net.PacketConn
	from net.Addr
}

type siteFlow struct {
	send   chan sitePacket
	cancel context.CancelFunc
}

// All listeners share a visitor's connection to the site. Only the first
// flight can start one, using a configured or authenticated site name.
func (e *endpoint) forwardSite(addr net.Addr, name string, start bool, packets ...[]byte) {
	if e.config.DialLookSite == nil || len(packets) == 0 {
		return
	}
	key := addr.String()
	e.mu.Lock()
	f := e.visitors[key]
	if f == nil && start && e.visitors != nil && len(e.visitors) < maxSiteFlows {
		site := e.observers[name]
		if site == nil {
			site = e.observers[e.firstSite]
		}
		if site != nil {
			ctx, cancel := context.WithCancel(context.Background())
			f = &siteFlow{send: make(chan sitePacket, 32), cancel: cancel}
			e.visitors[key] = f
			e.siteWG.Add(1)
			go e.serveSite(ctx, f, site, addr)
		}
	}
	e.mu.Unlock()
	if f == nil {
		return
	}
	for _, b := range packets {
		select {
		case f.send <- sitePacket{data: bytes.Clone(b), pc: e.pc, from: addr}:
		default:
			return
		}
	}
}

func (s *Server) serveSite(ctx context.Context, f *siteFlow, site *siteObserver, addr net.Addr) {
	defer s.siteWG.Done()
	defer func() {
		f.cancel()
		s.mu.Lock()
		delete(s.visitors, addr.String())
		s.mu.Unlock()
	}()
	dialCtx, stop := context.WithTimeout(ctx, handshakeTimeout)
	conn, err := dialSocket(dialCtx, site.dial)
	stop()
	if err != nil {
		return
	}
	if from := addrPort(addr).Addr(); from.IsValid() && !from.IsLoopback() && from == addrPort(conn.remote).Addr() {
		_ = conn.Close()
		return
	}
	f.relay(ctx, conn)
}

// A UDP socket can report a previous datagram's loss as an
// error on the next read. A successful read starts the allowance over.
func readSite(ctx context.Context, conn net.PacketConn, replies chan<- []byte) {
	defer close(replies)
	buf := make([]byte, 2048)
	failures := 0
	for {
		n, _, err := conn.ReadFrom(buf)
		if err != nil {
			failures++
			if failures > maxSiteErrors || errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return
			}
			continue
		}
		failures = 0
		select {
		case replies <- bytes.Clone(buf[:n]):
		case <-ctx.Done():
			return
		}
	}
}

func (f *siteFlow) relay(ctx context.Context, conn dialedSocket) {
	stop := contextutils.AfterFunc(ctx, func() { _ = conn.Close() })
	replies := make(chan []byte, 8)
	go readSite(ctx, conn.PacketConn, replies)
	defer func() {
		if stop() {
			_ = conn.Close()
		}
		f.cancel()
		for range replies {
		}
	}()

	var path sitePath
	var pc net.PacketConn
	var addr net.Addr
	var pending [][]byte
	held := 0
	timer := time.AfterFunc(siteIdle, f.cancel)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case p := <-f.send:
			timer.Reset(siteIdle)
			pc, addr = p.pc, p.from
			path.received(p.data)
			for len(pending) > 0 && path.allow(pending[0]) {
				_, _ = pc.WriteTo(pending[0], addr)
				held -= len(pending[0])
				pending[0] = nil
				pending = pending[1:]
			}
			// Losing a datagram (for example an MTU probe) does not end the flow.
			_, _ = conn.WriteTo(p.data, conn.remote)
		case b, ok := <-replies:
			if !ok {
				return
			}
			timer.Reset(siteIdle)
			// Some sites check the limit before starting a datagram. A
			// further one after the allowance ran out is unambiguous.
			if !path.validated && path.budget <= int64(held) {
				path.exceeded = true
			}
			if pc != nil && path.allow(b) {
				_, _ = pc.WriteTo(b, addr)
			} else if held+len(b) <= maxSiteHeld {
				pending = append(pending, b)
				held += len(b)
			}
		}
	}
}

// Apply QUIC's three-times anti-amplification limit until a site CID
// or a Handshake following a bounded response validates the address.
type sitePath struct {
	budget    int64
	validated bool
	answered  bool
	exceeded  bool
	tooMany   bool
	clientIDs [][]byte
	serverIDs [][]byte
}

// A visitor can coalesce its Handshake with an Initial or 0-RTT packet.
// QUIC v2 rotates the long-header type codes (RFC 9369 §3.2).
func siteHandshake(b []byte) bool {
	r := cursor{b: b}
	for len(r.b) >= quicLongBaseSize && !r.bad {
		kind := r.u8() & quicLongTypeMask
		if kind&quicHeaderMask != quicHeaderMask {
			return false
		}
		switch r.u32() {
		case quicVersion:
		case quicVersion2:
			if kind == initialPacket {
				return false // Retry
			}
			kind -= earlyPacket - initialPacket
		default:
			return false
		}
		if len(r.vector8()) > quicMaxCIDSize || len(r.vector8()) > quicMaxCIDSize {
			return false
		}
		switch kind {
		case initialPacket:
			r.quicVector()
		case retryPacket:
			return false
		}
		if len(r.quicVector()) < quicSampleEnd || r.bad {
			return false
		}
		if kind == handshakeLong {
			return true
		}
	}
	return false
}

func hasID(ids [][]byte, id []byte) bool {
	for _, v := range ids {
		if bytes.Equal(id, v) {
			return true
		}
	}
	return false
}

func (p *sitePath) received(b []byte) {
	if p.validated || len(b) == 0 {
		return
	}
	p.budget += int64(3 * len(b))
	if b[0]&quicLongBit == 0 {
		// Only the endpoints know the length of a short header's ID.
		for _, id := range p.serverIDs {
			if bytes.HasPrefix(b[1:], id) {
				p.validated = true
				return
			}
		}
		return
	}
	dst, _, ok := longIDs(b)
	if !ok {
		return
	}
	// Only the site can authenticate a Handshake. Rely on its own
	// validation only while it has observed the same amplification limit.
	if hasID(p.serverIDs, dst) || p.answered && !p.exceeded && siteHandshake(b) {
		p.validated = true
	} else if !hasID(p.clientIDs, dst) {
		if len(p.clientIDs) >= maxSiteIDs {
			p.tooMany = true
		} else {
			p.clientIDs = append(p.clientIDs, bytes.Clone(dst))
		}
	}
}

func (p *sitePath) allow(b []byte) bool {
	if p.validated {
		return true
	}
	// A version negotiation may echo an ID the visitor chose. Once the
	// visitor's ID history overflows we cannot safely learn any more.
	if !p.tooMany && len(p.serverIDs) < maxSiteIDs {
		_, src, ok := longIDs(b)
		if ok && len(src) >= minSiteCIDSize && !hasID(p.clientIDs, src) && !hasID(p.serverIDs, src) {
			p.serverIDs = append(p.serverIDs, bytes.Clone(src))
		}
	}
	if int64(len(b)) > p.budget {
		return false
	}
	p.budget -= int64(len(b))
	p.answered = p.answered || len(b) > 0
	return true
}

// All ports share the same site list and observed flight layouts. Updates
// use Server.mu. Sampling a site runs entirely outside it.
type siteObserver struct {
	cancel  context.CancelFunc
	dial    DialFunc
	layouts atomic.Pointer[[]flightLayout]
}

func (c *Config) autoLookSite() bool {
	return c.DialLookSite != nil && c.LookSite == ""
}

func (s *Server) startSites() {
	if s.config.DialLookSite == nil {
		return
	}
	s.observers = make(map[string]*siteObserver)
	s.visitors = make(map[string]*siteFlow)
	if s.config.LookSite != "" {
		s.firstSite, _, _ = net.SplitHostPort(s.config.LookSite)
		s.watchSite(s.firstSite, s.config.LookSite)
	}
}

func (s *Server) stopSites() {
	s.mu.Lock()
	for _, f := range s.visitors {
		f.cancel()
	}
	s.visitors = nil
	for _, w := range s.observers {
		w.cancel()
	}
	s.observers = nil
	s.firstSite = ""
	s.mu.Unlock()
	s.siteWG.Wait()
}

func (s *Server) siteFor(name string) *siteObserver {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.config.LookSite != "" {
		name = s.firstSite
	}
	return s.observers[name]
}

// Prefer the longest running sessions, in path order. When the last one
// leaves, continue serving its sites until another client supplies names.
func (s *Server) refreshSites() {
	if !s.config.autoLookSite() {
		return
	}
	var active []*session
	for id, link := range s.sessions {
		if link.wire.mode == quic && link.wire.id == id {
			active = append(active, link)
		}
	}
	sort.Slice(active, func(i, j int) bool { return active[i].epoch.Before(active[j].epoch) })
	names := make(map[string]bool)
	for _, link := range active {
		for _, name := range link.sites {
			if name == "" || names[name] {
				continue
			}
			if len(names) == 0 {
				s.firstSite = name
			}
			names[name] = true
			if s.observers[name] == nil {
				s.watchSite(name, net.JoinHostPort(name, "443"))
			}
			if len(names) == 16 {
				break
			}
		}
		if len(names) == 16 {
			break
		}
	}
	if len(names) > 0 {
		for name, w := range s.observers {
			if !names[name] {
				w.cancel()
				delete(s.observers, name)
			}
		}
	}
}

func (s *Server) watchSite(name, address string) {
	ctx, cancel := context.WithCancel(context.Background())
	w := &siteObserver{
		cancel: cancel,
		dial: func(ctx context.Context) (net.PacketConn, net.Addr, error) {
			return s.config.DialLookSite(ctx, address)
		},
	}
	s.observers[name] = w
	if !validServerName(name) {
		return
	}
	s.siteWG.Add(1)
	go func() {
		defer s.siteWG.Done()
		ticker := time.NewTicker(6 * time.Hour)
		defer ticker.Stop()
		for {
			var samples []flightLayout
			for i := 0; i < 4 && ctx.Err() == nil; i++ {
				layout, ok := observeFlight(ctx, name, w.dial)
				if !ok {
					break
				}
				if layout != nil {
					samples = append(samples, layout)
				}
				if i == 3 {
					w.layouts.Store(&samples)
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}

func observeFlight(ctx context.Context, name string, open DialFunc) (flightLayout, bool) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := dialSocket(ctx, open)
	if err != nil {
		return nil, false
	}
	defer conn.Close()
	stop := contextutils.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	x, err := (&credentials{psk: randomBytes(32)}).initiate(quic, 0)
	if err != nil {
		return nil, false
	}
	x.request = nil
	f, err := x.newFlight(name)
	if err != nil {
		return nil, false
	}
	if err := f.send(conn); err != nil {
		return nil, false
	}

	var layout flightLayout
	var stream cryptoStream
	buf := make([]byte, maxSiteFlight)
	var last time.Time
	for i := 0; i < 24; i++ {
		if err := conn.SetReadDeadline(time.Now().Add(700 * time.Millisecond)); err != nil {
			return nil, false
		}
		n, _, err := conn.ReadFrom(buf)
		now := time.Now()
		if err != nil || n == 0 || !last.IsZero() && now.Sub(last) > 100*time.Millisecond {
			break
		}
		last = now
		var shapes []packetShape
		for b := buf[:n]; len(b) > 0; {
			part := packetShape{kind: b[0] & quicLongTypeMask, size: len(b)}
			switch {
			case b[0] == 0:
				part.kind = 0
			case b[0]&quicHeaderMask == quicFixedBit:
				part.kind = quicFixedBit
			default:
				p, ok := parseLong(b)
				if !ok || len(p.dcid) != 0 {
					return nil, false
				}
				part.size = len(p.data)
				if p.kind == initialPacket {
					data, pn, ok := f.server.open(p)
					if !ok || !stream.parseFrames(data, pn, &part) {
						return nil, false
					}
				}
			}
			shapes = append(shapes, part)
			b = b[part.size:]
		}
		layout = append(layout, shapes)
	}
	hello, missing := stream.hello()
	if _, ok := parseTLSHello(hello, true); !ok || missing != 0 {
		return nil, false
	}
	if !layout.normalize(len(hello)) {
		return nil, true
	}
	return layout, true
}
