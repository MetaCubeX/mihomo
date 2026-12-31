package tsubasa

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/metacubex/mihomo/common/contextutils"

	"golang.org/x/exp/slices"
)

// A client keeps a stable order of names for the same server. Distinct
// paths can use distinct names once the server announces CapElsewhere.
var lookNames = [...]string{
	"www.balenciaga.com", "www.beneteau.com", "www.bottegaveneta.com", "www.choicehotels.com",
	"www.concur.com", "www.dell.com", "www.etam.com", "www.frenchbee.com",
	"www.fullertonhotels.com", "www.hansgrohe.com", "www.hitachi-hightech.com", "www.intervalworld.com",
	"www.keurigdrpepper.com", "www.lacoste.com", "www.loewe.com", "www.maersk.com",
	"www.maxongroup.com", "www.moet.com", "www.parkhotelgroup.com", "www.repsol.com",
	"www.scalemates.com", "www.sephora.fr", "www.siriusxm.com", "www.statsperform.com",
	"www.swarovski.com", "www.trivago.com", "www.trivago.hk", "www.trivago.jp",
	"www.weatherford.com",
}

const (
	siteBan   = 24 * time.Hour
	siteTries = 3
)

type siteHello struct {
	to       netip.AddrPort
	name     string
	at       time.Time
	answered bool
}

type lookHistory struct {
	cache              *lookCache
	ports              []uint16
	mu                 sync.Mutex
	server             netip.AddrPort
	names              []string
	hellos             []*siteHello
	once               map[string]time.Time
	doubt              *siteHello
	twoKeys, returning bool
	failed             int
	next               netip.AddrPort
}

func (h *lookHistory) sent(to netip.AddrPort, name string) *siteHello {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now()
	for len(h.hellos) > 0 && now.Sub(h.hellos[0].at) > 5*time.Minute {
		h.hellos[0] = nil
		h.hellos = h.hellos[1:]
	}
	v := &siteHello{to: to, name: name, at: now}
	h.hellos = append(h.hellos, v)
	return v
}

func (h *lookHistory) answered(v *siteHello) {
	h.mu.Lock()
	v.answered = true
	h.mu.Unlock()
}

// Only a hello immediately preceding the silence is suspect. Give priority
// to a name for which a handshake actually completed.
func (h *lookHistory) suspect(to netip.AddrPort, arrived, since time.Time) *siteHello {
	h.mu.Lock()
	defer h.mu.Unlock()
	var candidate *siteHello
	for _, v := range h.hellos {
		if v.to == to && !v.at.After(since) && !v.at.Before(arrived.Add(-time.Second)) && (candidate == nil || v.answered) {
			candidate = v
		}
	}
	if candidate != nil {
		h.doubt = candidate
	}
	return candidate
}

func (h *lookHistory) resolve(v *siteHello, moved, failed bool, silence time.Duration) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.doubt == v {
		h.doubt = nil
	}
	now := time.Now()
	if !moved {
		if v.answered && silence > 30*time.Second {
			h.exclude(v.name, now)
		}
		return
	}
	if failed {
		if v.answered || now.Sub(h.once[v.name]) <= siteBan {
			h.exclude(v.name, now)
		} else {
			if h.once == nil {
				h.once = make(map[string]time.Time)
			}
			h.once[v.name] = now
		}
	}
}

type siteChoice struct {
	server            netip.AddrPort
	index             int
	name              string
	names             []string
	preferred         int
	oneKey, returning bool
}

func (c *clientPeer) siteFor(server netip.AddrPort, index int, initial bool) siteChoice {
	h := &c.look
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.cache == nil {
		if server.IsValid() {
			h.cache = &c.owner.lookCache
		} else {
			// A proxy may hide the address. Keep such peers separate.
			h.cache = &lookCache{}
		}
	}
	known, cut := h.cache.known(server, c.config.TwoKeys)
	if h.server != server || len(h.names) == 0 {
		h.server, h.failed, h.returning = server, 0, false
		h.next = netip.AddrPort{}
		h.names = nil
		keys := make(map[string]string)
		for _, name := range lookNames {
			if slices.Contains(c.config.names, name) {
				continue
			}
			h.names = append(h.names, name)
			mac := hmac.New(sha256.New, c.owner.keys.psk)
			mac.Write([]byte("site " + server.String() + " " + name))
			keys[name] = string(mac.Sum(nil))
		}
		sort.Slice(h.names, func(i, j int) bool { return keys[h.names[i]] < keys[h.names[j]] })
		h.names = append(slices.Clone(c.config.names), h.names...)
	}
	if initial {
		h.ports, h.twoKeys = known.ports, known.twoKeys
		index += h.failed
	}
	var names []string
	preferred := 0
	for i, name := range h.names {
		if h.doubt != nil && name == h.doubt.name || !cut[name].IsZero() {
			continue
		}
		names = append(names, name)
		if i < len(c.config.names) {
			preferred++
		}
	}
	if len(names) == 0 {
		names = h.names
	}
	n := len(names)
	if preferred != 0 && (!initial || index < siteTries*len(c.config.names)) {
		n = preferred
	}
	return siteChoice{
		server: server, index: index, name: names[index%n], names: names, preferred: n,
		oneKey: !h.twoKeys, returning: h.returning,
	}
}

func (c *clientPeer) recordQUIC(s *session, failures int, next netip.AddrPort) {
	h := &c.look
	h.mu.Lock()
	defer h.mu.Unlock()
	h.next = next
	if s == nil {
		h.failed += failures
		if h.twoKeys {
			h.cache.record(h.server, true, failures)
		}
		return
	}
	if given := c.config.names; len(given) > 0 && h.failed >= siteTries*len(given) && !slices.Contains(given, s.paths[0].choice.name) {
		for _, name := range given {
			h.exclude(name, time.Now())
		}
	}
	h.next = netip.AddrPort{}
	h.failed, h.returning = 0, s.wire.peerCaps&capBack != 0
	h.cache.record(h.server, s.wire.peerCaps&capTwoKeys != 0, 0)
}

func (c *clientPeer) openQUIC(ctx context.Context, conn dialedSocket, site siteChoice, invited *invitation) (*session, error) {
	stop := contextutils.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	x, err := c.owner.keys.initiate(quic, c.config.capabilities())
	if err != nil {
		return nil, err
	}
	x.oneKey, x.returning = site.oneKey, site.returning
	choice := c.chooseFlow(conn, site, false, "", "")
	site.name = choice.name
	v := c.look.sent(addrPort(conn.remote), site.name)
	w, err := x.quicHandshake(ctx, conn, site.name, invited, 0)
	if err != nil {
		return nil, err
	}
	c.look.answered(v)
	s := c.connected(w, conn, time.Since(v.at))
	s.serverAddr, s.siteIndex = site.server, site.index
	s.paths[0].choice = choice
	return s, nil
}

func (c *clientPeer) quicTargets(server netip.AddrPort, r *renewal) (first, other, next netip.AddrPort, places []netip.AddrPort) {
	first = server
	if c.config.DialPath == nil || !server.IsValid() {
		return
	}
	if s := c.current; s != nil {
		s.mu.Lock()
		if p := s.plan; p != nil && p.server == server {
			first = p.primary
			if p.preferred.IsValid() {
				first = p.preferred
			}
			places = append(places, p.places...)
		}
		s.mu.Unlock()
	}
	c.look.mu.Lock()
	if len(places) == 0 {
		places = c.config.endpoints(server, []uint16{server.Port()})
		if ports := c.look.ports; len(c.config.Ports) == 0 && c.look.server == server && len(ports) > 1 {
			first = netip.AddrPortFrom(server.Addr(), ports[0])
		}
	}
	if c.look.server == server && c.look.next.IsValid() && slices.Contains(places, c.look.next) {
		first = c.look.next
	}
	c.look.mu.Unlock()
	if r == nil && first != server {
		other = server
	} else if r != nil && !r.since.IsZero() {
		other = c.alternate(server, first)
	}
	// Cycle through listening ports on failure. A spare can be tried
	// alongside a silent port, but is never assumed to be listening.
	if len(places) > 1 || len(places) == 1 && first != places[0] {
		next = places[0]
		for i, addr := range places {
			if addr == first {
				next = places[(i+1)%len(places)]
				break
			}
		}
	}
	return
}

func (c *clientPeer) connectQUIC(ctx context.Context, conn dialedSocket, r *renewal) (*session, error) {
	server := addrPort(conn.remote)
	primary := c.siteFor(server, 0, true)
	first, other, next, places := c.quicTargets(server, r)
	var invited *invitation
	if r != nil {
		invited = r.invited
	}
	parallel := len(c.config.Ports) > 1 && (r == nil || !r.since.IsZero())
	if !parallel && first != server && other != server {
		_ = conn.Close()
	}

	type result struct {
		s   *session
		err error
	}
	// Freeze both choices before a fast answer resets the failure count
	// and enables return visits on the other socket.
	dial := func(ctx context.Context, addr netip.AddrPort, site siteChoice) result {
		socket := conn
		var err error
		if addr != server {
			socket, err = c.config.dialAt(ctx, addr)
		}
		var s *session
		if err == nil {
			s, err = c.openQUIC(ctx, socket, site, invited)
		}
		if err != nil && socket.PacketConn != nil {
			_ = socket.Close()
		}
		return result{s, err}
	}
	if (r == nil || parallel) && next.IsValid() {
		// Try the last working port and the configured address before
		// the remaining places. Only the configured address has a socket.
		targets := []netip.AddrPort{first}
		socketIndex := 0
		if first != server {
			socketIndex = 1
			targets = append(targets, server)
		}
		for _, addr := range places {
			if addr != first && addr != server {
				targets = append(targets, addr)
			}
		}
		group := 1
		if parallel {
			group = len(c.config.Ports)
		}
		res, started := raceDials(ctx, len(targets), group, func(ctx context.Context, i int) (*session, error) {
			site := primary
			if i > 0 {
				site = c.siteFor(server, i, true)
			}
			r := dial(ctx, targets[i], site)
			return r.s, r.err
		}, (*session).discard)
		if started <= socketIndex {
			_ = conn.Close()
		}
		if res.value != nil || ctx.Err() != context.Canceled {
			c.recordQUIC(res.value, started, next)
		}
		return res.value, res.err
	}
	if !other.IsValid() {
		res := dial(ctx, first, primary)
		if res.err == nil || ctx.Err() != context.Canceled {
			c.recordQUIC(res.s, 1, next)
		}
		return res.s, res.err
	}

	// A late answer from the old port rules out a site failure. Wait for
	// it independently so a good replacement can be used immediately.
	attempt, cancel := context.WithTimeout(c.owner.ctx, invited.timeout())
	stop := contextutils.AfterFunc(ctx, cancel)
	secondary := c.siteFor(server, 1, true)
	results := make(chan result, 2)
	go func() { results <- dial(attempt, first, primary) }()
	go func() { results <- dial(attempt, other, secondary) }()
	res := <-results
	if res.err != nil {
		res = <-results
		stop()
		cancel()
		if res.s != nil || ctx.Err() != context.Canceled {
			c.recordQUIC(res.s, 2, next)
		}
		if r != nil && r.site != nil && res.s != nil && addrPort(res.s.remote) != r.site.to && (first == r.site.to || other == r.site.to) {
			r.failed = true
		}
	} else {
		c.recordQUIC(res.s, 0, netip.AddrPort{})
		stop()
		var late chan bool
		if r != nil && r.site != nil && addrPort(res.s.remote) != r.site.to && (first == r.site.to || other == r.site.to) {
			late = make(chan bool, 1)
			r.late = late
		} else {
			cancel()
		}
		c.owner.pending.Add(1)
		go func() {
			defer c.owner.pending.Done()
			defer cancel()
			other := <-results
			if other.s != nil {
				other.s.discard()
			}
			if late != nil {
				late <- other.err != nil && attempt.Err() != context.Canceled
			}
		}()
	}
	return res.s, res.err
}
