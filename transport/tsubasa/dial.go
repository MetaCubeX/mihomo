package tsubasa

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/metacubex/mihomo/common/contextutils"
	"github.com/metacubex/randv2"
	"golang.org/x/exp/slices"
)

// Keep each dial result paired with its destination while paths race.
type dialedSocket struct {
	net.PacketConn
	remote net.Addr
}

// A dial through a proxy can finish after another path has won. Transfer
// ownership only while the caller is still waiting for this socket.
func dialSocket(ctx context.Context, dial DialFunc) (dialedSocket, error) {
	if err := ctx.Err(); err != nil {
		return dialedSocket{}, err
	}
	type result struct {
		socket dialedSocket
		err    error
	}
	ready := make(chan result)
	go func() {
		conn, remote, err := dial(ctx)
		if err == nil {
			setUDPBuffers(conn)
		}
		select {
		case ready <- result{dialedSocket{conn, remote}, err}:
		case <-ctx.Done():
			if conn != nil {
				_ = conn.Close()
			}
		}
	}()
	select {
	case r := <-ready:
		if err := ctx.Err(); err != nil {
			r.err = err
		}
		if r.err != nil && r.socket.PacketConn != nil {
			_ = r.socket.Close()
			return dialedSocket{}, r.err
		}
		return r.socket, r.err
	case <-ctx.Done():
		return dialedSocket{}, ctx.Err()
	}
}

func (c *Config) dialAt(ctx context.Context, addr netip.AddrPort) (dialedSocket, error) {
	dial := c.DialPath
	return dialSocket(ctx, func(ctx context.Context) (net.PacketConn, net.Addr, error) {
		return dial(ctx, addr)
	})
}

// The first socket normally supplies the resolved server address. A slow
// resolver or proxy must not prevent the explicit alternates from dialing.
func (c *clientPeer) firstSocket(ctx context.Context) (dialedSocket, error) {
	if c.config.DialPath == nil {
		return dialSocket(ctx, c.dialer.Dial)
	}
	port := c.dialer.Port
	if len(c.config.Ports) != 0 {
		port = c.config.Ports[0]
	}
	var others []netip.AddrPort
	if s := c.current; s != nil {
		s.mu.Lock()
		if p := s.plan; p != nil {
			if port == 0 {
				port = p.server.Port()
			}
			if p.primary.IsValid() && p.primary != p.server {
				others = append(others, p.primary)
			}
		}
		s.mu.Unlock()
	}
	for _, addr := range c.config.Also {
		if addr.Port() == 0 {
			addr = netip.AddrPortFrom(addr.Addr(), port)
		}
		if addr.Port() != 0 && !slices.Contains(others, addr) {
			others = append(others, addr)
		}
	}
	result, _ := raceDials(ctx, len(others)+1, 1, func(ctx context.Context, i int) (dialedSocket, error) {
		if i > 0 {
			return c.config.dialAt(ctx, others[i-1])
		}
		conn, err := dialSocket(ctx, c.dialer.Dial)
		if err != nil || len(c.config.Ports) == 0 {
			return conn, err
		}
		// A reload can change the allowed ports without changing the resolver.
		at := addrPort(conn.remote)
		if at.IsValid() && slices.Contains(c.config.Ports, at.Port()) {
			return conn, nil
		}
		_ = conn.Close()
		if !at.IsValid() {
			return dialedSocket{}, errors.New("tsubasa: a port list requires a resolved server address")
		}
		ports := c.config.Ports
		result, _ := raceDials(ctx, len(ports), 1, func(ctx context.Context, i int) (dialedSocket, error) {
			return c.config.dialAt(ctx, netip.AddrPortFrom(at.Addr(), ports[i]))
		}, func(conn dialedSocket) { _ = conn.Close() })
		return result.value, result.err
	}, func(conn dialedSocket) { _ = conn.Close() })
	return result.value, result.err
}

func (c Config) endpoints(server netip.AddrPort, ports []uint16) []netip.AddrPort {
	if len(c.Ports) != 0 {
		ports = c.Ports
	}
	out := make([]netip.AddrPort, 0, len(ports))
	seen := make(map[netip.AddrPort]bool)
	add := func(addr netip.AddrPort) {
		if !seen[addr] {
			out = append(out, addr)
			seen[addr] = true
		}
	}
	for _, addr := range append([]netip.AddrPort{netip.AddrPortFrom(server.Addr(), 0)}, c.Also...) {
		if addr.Port() != 0 {
			add(addr)
			continue
		}
		for _, port := range ports {
			add(netip.AddrPortFrom(addr.Addr(), port))
		}
	}
	return out
}

// Each source port can take a different route. Spread the attempts over
// known endpoints, keeping the one that was last answering at the front.
func (c *clientPeer) candidates(server netip.AddrPort) []netip.AddrPort {
	if !server.IsValid() || c.config.DialPath == nil {
		return nil
	}
	ports := []uint16{server.Port()}
	first := server
	if s := c.current; s != nil {
		s.mu.Lock()
		if p := s.plan; p != nil && p.server == server {
			if len(p.ports) != 0 {
				ports = append([]uint16(nil), p.ports...)
			}
			first = p.primary
			if p.preferred.IsValid() {
				first = p.preferred
			}
		}
		s.mu.Unlock()
	}
	places := c.config.endpoints(server, ports)
	if !slices.Contains(places, first) && first.IsValid() {
		places = append([]netip.AddrPort{first}, places...)
	}
	start, hosts := 0, make(map[netip.Addr]bool)
	for i, p := range places {
		if p == first {
			start = i
		}
		hosts[p.Addr()] = true
	}
	n := min(max(4*len(hosts), len(c.config.Ports)), 8)
	addrs := make([]netip.AddrPort, n)
	step := max(1, len(places)/n)
	for i := range addrs {
		addrs[i] = places[(start+i*step)%len(places)]
	}
	return addrs
}

// Native handshakes can span ports. A different source IP needs its own
// key exchange and its own evidence that long pieces can get through.
type ipRoute struct {
	server, local netip.Addr
}

func (r ipRoute) valid() bool {
	return r.server.IsValid() && !r.server.IsUnspecified() && r.local.IsValid() && !r.local.IsUnspecified()
}

type dialFlow struct {
	dialedSocket
	addr           netip.AddrPort
	route          ipRoute
	index, answers int
	writing        bool
	stop           func() bool
}

type dialReply struct {
	flow *dialFlow
	data []byte
	err  error
}

type dialAttempt struct {
	*clientExchange
	route  ipRoute
	ports  int
	retry  bool
	sentAt time.Time
	trip   time.Duration
}

func pieceWait(trip time.Duration) time.Duration {
	return min(time.Second, max(60*time.Millisecond, trip+trip/4+20*time.Millisecond))
}

func (f *dialFlow) listen(ctx context.Context, replies chan<- dialReply) {
	// A proxy can finish a pending read after the handoff to readPath.
	// Leave room for the first full-sized datagram in that case.
	var buf [maxPacketSize]byte
	for ctx.Err() == nil {
		n, _, err := f.ReadFrom(buf[:])
		if tooLarge(err) {
			continue
		}
		select {
		case replies <- dialReply{f, bytes.Clone(buf[:n]), err}:
		case <-ctx.Done():
			return
		}
		if err != nil {
			return
		}
	}
}

// A blocked candidate must not hold up replies from the other sockets.
func (g *dialGroup) ask(f *dialFlow, a *dialAttempt, more bool) {
	if f.writing {
		return
	}
	f.writing = true
	var packets [][]byte
	if len(g.flows) == 1 && !more {
		packets = a.flight()
	} else {
		n := len(a.parts)
		if n == thirdsParts {
			// Alternate five and four packets across the four ports.
			// A partial reply always gets five more on the best port.
			n += 2
			if !more {
				n -= a.ports % 2
			}
		}
		packets = a.packets(n)
		a.ports++
	}
	g.workers.Add(1)
	go func() {
		defer g.workers.Done()
		g.writes <- dialReply{flow: f, err: f.writeFlight(packets)}
	}()
}

func (f *dialFlow) writeFlight(packets [][]byte) error {
	for _, packet := range packets {
		if n, err := f.WriteTo(packet, f.remote); err != nil {
			if n != 0 || timeout(err) {
				return err
			}
			if _, err = f.WriteTo(packet, f.remote); err != nil {
				return err
			}
		}
	}
	return nil
}

// Only the coordinator changes sockets and exchanges. Readers publish
// datagrams and dialers hand over ownership, or close on cancellation.
type dialGroup struct {
	flows       []*dialFlow
	ready       chan dialReply
	replies     chan dialReply
	writes      chan dialReply
	workers     sync.WaitGroup
	outstanding int
	lastErr     error
	run         context.Context
	cancel      context.CancelFunc
}

func (c *clientPeer) startDial(ctx context.Context, first dialedSocket) *dialGroup {
	server := addrPort(first.remote)
	targets := c.candidates(server)
	if len(targets) == 0 {
		targets = []netip.AddrPort{server}
	}
	run, cancel := context.WithCancel(ctx)
	g := &dialGroup{
		flows:       make([]*dialFlow, len(targets)),
		ready:       make(chan dialReply),
		replies:     make(chan dialReply, 2*len(targets)),
		writes:      make(chan dialReply, len(targets)),
		outstanding: len(targets),
		lastErr:     errHandshakeTimeout,
		run:         run,
		cancel:      cancel,
	}
	for i, addr := range targets {
		f := &dialFlow{index: i, addr: addr}
		if first.PacketConn != nil && addr == server {
			f.dialedSocket, first = first, dialedSocket{}
			g.start(ctx, f)
			continue
		}
		g.workers.Add(1)
		go func() {
			defer g.workers.Done()
			conn, err := c.config.dialAt(run, f.addr)
			f.dialedSocket = conn
			select {
			case g.ready <- dialReply{flow: f, err: err}:
			case <-run.Done():
				if conn.PacketConn != nil {
					_ = conn.Close()
				}
			}
		}()
	}
	if first.PacketConn != nil {
		_ = first.Close()
	}
	return g
}

// keep interrupts pending reads without closing the winning sockets. Arm
// them for the longest exchange before the first read, even on a proxy.
func (g *dialGroup) start(ctx context.Context, f *dialFlow) {
	if err := f.SetReadDeadline(time.Now().Add(2 * handshakeTimeout)); err != nil {
		g.lastErr = err
		g.outstanding--
		_ = f.Close()
		return
	}
	f.stop = contextutils.AfterFunc(ctx, func() { _ = f.Close() })
	f.route = ipRoute{server: f.addr.Addr(), local: addrPort(f.LocalAddr()).Addr()}
	g.flows[f.index] = f
	g.workers.Add(1)
	go func() {
		defer g.workers.Done()
		f.listen(g.run, g.replies)
	}()
}

func (f *dialFlow) close() {
	if f.stop != nil {
		if f.stop() {
			_ = f.Close()
		}
		f.stop = nil
	}
}

func (g *dialGroup) close() {
	g.cancel()
	for _, f := range g.flows {
		if f != nil {
			f.close()
		}
	}
	g.workers.Wait()
}

func (g *dialGroup) best(route ipRoute) []*dialFlow {
	var list []*dialFlow
	for _, f := range g.flows {
		if f != nil && f.route == route && f.answers >= 0 {
			list = append(list, f)
		}
	}
	sort.SliceStable(list, func(i, j int) bool { return list[i].answers > list[j].answers })
	return list
}

func (g *dialGroup) wrote(r dialReply) {
	r.flow.writing = false
	if r.err != nil && r.flow.answers >= 0 {
		g.lastErr, r.flow.answers = r.err, -1
		g.outstanding--
	}
}

// Interrupt only the readers on sockets we may reuse. A write interrupted
// by a deadline could leave the proxy connection unusable.
func (g *dialGroup) keep(route ipRoute, count int) ([]*dialFlow, error) {
	g.cancel()
	// An answer can arrive before the last packet of a flight has been
	// written. Only wait if every answering socket is still writing.
	for {
		for len(g.writes) > 0 {
			g.wrote(<-g.writes)
		}
		var ready, busy bool
		for _, f := range g.flows {
			if f != nil && f.route == route && f.answers > 0 {
				ready = ready || !f.writing
				busy = busy || f.writing
			}
		}
		if ready || !busy {
			break
		}
		g.wrote(<-g.writes)
	}
	for _, f := range g.flows {
		if f == nil {
			continue
		}
		if f.route != route || f.answers < 0 || f.writing {
			f.answers = -1
			f.close()
			continue
		}
		if err := f.SetReadDeadline(time.Now()); err != nil {
			g.lastErr, f.answers = err, -1
			f.close()
		}
	}
	g.workers.Wait()
	// Only a socket that answered can be the primary. A failed handoff
	// on one candidate must not invalidate the others.
	list := g.best(route)
	kept := list[:0]
	for _, f := range list {
		if len(kept) == count || len(kept) == 0 && f.answers == 0 {
			break
		}
		if err := f.SetReadDeadline(time.Time{}); err != nil {
			g.lastErr = err
			continue
		}
		kept = append(kept, f)
	}
	if len(kept) == 0 {
		return nil, g.lastErr
	}
	return kept, nil
}

func (c *clientPeer) connectNative(ctx context.Context, first dialedSocket, mode wireMode, invited *invitation) (*session, error) {
	server := addrPort(first.remote)
	g := c.startDial(ctx, first)
	defer g.close()
	a, w, err := g.exchange(ctx, c, mode, invited)
	if err != nil {
		return nil, err
	}
	kept, err := g.keep(a.route, c.config.Paths)
	if err != nil {
		return nil, err
	}
	primary := kept[0].dialedSocket
	if w.chain != nil {
		if err := a.runKEM(ctx, primary, w); err != nil {
			return nil, err
		}
	}
	// Forget a route only after a fresh exchange wins. A late answer
	// to the first flight can still establish that thirds work.
	if a.retry || w.caps&capThirds == 0 {
		c.owner.lookCache.setThirds(a.route, false)
	}
	s := c.connected(w, primary, a.trip)
	s.serverAddr = server
	for i, f := range kept {
		f.stop()
		f.stop = nil
		if i > 0 {
			now := time.Now()
			p := newPath(byte(i), f.remote, s.baseMTU, now)
			p.conn = f.PacketConn
			s.installPath(p, now)
		}
	}
	return s, nil
}

// One new exchange per IP pair on each unanswered round. A partial answer
// instead requests more pieces on the socket that heard the most.
func (g *dialGroup) exchange(ctx context.Context, c *clientPeer, mode wireMode, invited *invitation) (*dialAttempt, *wire, error) {
	caps := c.config.capabilities()
	var attempts []*dialAttempt
	var partial *dialAttempt
	delay := 250 * time.Millisecond
	retry := time.Now()
	var askAt time.Time
	var asked []bool
	var round map[ipRoute]*dialAttempt
	var firstRound bool
	timer := time.NewTimer(0)
	defer timer.Stop()
	for ctx.Err() == nil {
		now := time.Now()
		if g.outstanding == 0 {
			return nil, nil, g.lastErr
		}
		if !now.Before(retry) {
			if delay > 8*time.Second {
				partial = nil
			}
			retry = now.Add(delay)
			delay *= 2
			if partial != nil && partial.sent < helloPartLimit {
				if list := g.best(partial.route); len(list) > 0 {
					g.ask(list[0], partial, true)
					continue
				}
			}
			partial = nil
			if invited != nil {
				retry = now.Add(invited.delay(now))
			}
			firstRound = len(attempts) == 0
			round = make(map[ipRoute]*dialAttempt)
			asked, askAt = make([]bool, len(g.flows)), now
		}
		if !askAt.IsZero() && !now.Before(askAt) && len(g.replies) == 0 {
			askAt = time.Time{}
			for i, f := range g.flows {
				if f == nil || f.answers < 0 || asked[i] {
					continue
				}
				a := round[f.route]
				if a == nil {
					thirds := firstRound && c.owner.lookCache.useThirds(f.route)
					x, err := c.owner.keys.initiateNative(mode, caps, thirds)
					if err != nil {
						return nil, nil, err
					}
					a = &dialAttempt{clientExchange: x, route: f.route, retry: !firstRound, sentAt: time.Now()}
					round[f.route] = a
					attempts = append(attempts[max(0, len(attempts)-15):], a)
				}
				asked[i] = true
				g.ask(f, a, false)
				askAt = time.Now().Add(time.Duration(randv2.IntN(int(4 * time.Millisecond))))
				break
			}
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(time.Until(earlier(retry, askAt)))
		select {
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		case <-timer.C:
		case r := <-g.ready:
			if r.err != nil {
				g.outstanding--
				g.lastErr = r.err
				continue
			}
			g.start(ctx, r.flow)
			if askAt.IsZero() && partial == nil {
				askAt = time.Now()
			}
		case r := <-g.writes:
			g.wrote(r)
		case r := <-g.replies:
			f := r.flow
			if f.answers < 0 {
				continue
			}
			if r.err != nil {
				g.lastErr, f.answers = r.err, -1
				g.outstanding--
				if partial == nil {
					askAt = time.Now()
				}
				continue
			}
			for i := len(attempts) - 1; i >= 0; i-- {
				a := attempts[i]
				if a.route != f.route {
					continue
				}
				received := a.received.count
				w, err := a.readReply(r.data)
				if err != nil {
					return nil, nil, err
				}
				if w == nil && a.received.count == received {
					continue
				}
				f.answers++
				if a.trip == 0 {
					a.trip = time.Since(a.sentAt)
				}
				if w == nil {
					delay = pieceWait(a.trip)
					if partial == nil {
						partial = a
						askAt, retry = time.Time{}, time.Now().Add(delay)
					}
					break
				}
				return a, w, nil
			}
		}
	}
	return nil, nil, ctx.Err()
}
