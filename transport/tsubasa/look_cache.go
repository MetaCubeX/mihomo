package tsubasa

import (
	"net/netip"
	"sync"
	"time"

	"golang.org/x/exp/slices"
)

const maxCachedServers = 256

// A client keeps its handshake preferences across link and config changes.
type lookCache struct {
	mu      sync.Mutex
	servers map[netip.AddrPort]lookServer
	cut     map[string]time.Time
	thirds  map[netip.Addr]netip.Addr // server IP to the local IP that worked
	flows   map[ipRoute]*flowHistory
}

func (c *lookCache) useThirds(route ipRoute) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return route.local.IsValid() && c.thirds[route.server] == route.local
}

func (c *lookCache) setThirds(route ipRoute, passed bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !passed {
		if c.thirds[route.server] == route.local {
			delete(c.thirds, route.server)
		}
		return
	}
	if c.thirds == nil || len(c.thirds) >= maxCachedServers && !c.thirds[route.server].IsValid() {
		c.thirds = make(map[netip.Addr]netip.Addr)
	}
	c.thirds[route.server] = route.local
}

type lookServer struct {
	twoKeys bool
	ports   []uint16
	missed  int
}

func (c *lookCache) known(server netip.AddrPort, browser bool) (lookServer, map[string]time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	k, ok := c.servers[server]
	if !ok {
		k.twoKeys = browser
	}
	cut := make(map[string]time.Time)
	now := time.Now()
	for name, at := range c.cut {
		if !at.After(now) && now.Sub(at) <= siteBan {
			cut[name] = at
		} else {
			delete(c.cut, name)
		}
	}
	return k, cut
}

func (c *lookCache) store(server netip.AddrPort, k lookServer) {
	_, ok := c.servers[server]
	if c.servers == nil || !ok && len(c.servers) >= maxCachedServers {
		c.servers = make(map[netip.AddrPort]lookServer)
	}
	c.servers[server] = k
}

func (c *lookCache) record(server netip.AddrPort, browser bool, failures int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	k, ok := c.servers[server]
	if failures == 0 {
		k.twoKeys, k.missed = browser, 0
	} else {
		if ok && !k.twoKeys {
			return
		}
		k.missed += failures
		k.twoKeys = k.missed < 20
	}
	c.store(server, k)
}

func (h *lookHistory) exclude(name string, now time.Time) {
	c := h.cache
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cut == nil {
		c.cut = make(map[string]time.Time)
	}
	c.cut[name] = now
}

func (h *lookHistory) keep(p *pathPlan) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.server != p.server || !p.server.IsValid() || len(p.places)+len(p.spare) < 2 {
		return
	}
	first := p.server.Port()
	at := p.primary
	if p.preferred.IsValid() {
		at = p.preferred
	}
	if at.Addr() == p.server.Addr() {
		first = at.Port()
	}
	ports := []uint16{first}
	for _, addr := range p.places {
		if len(ports) < maxPorts && addr.Addr() == p.server.Addr() && !slices.Contains(ports, addr.Port()) {
			ports = append(ports, addr.Port())
		}
	}
	for _, port := range p.spare {
		if len(ports) < maxPorts && !slices.Contains(ports, port) {
			ports = append(ports, port)
		}
	}
	if slices.Contains(ports, 0) || slices.Equal(h.ports, ports) {
		return
	}
	h.ports = ports
	c := h.cache
	c.mu.Lock()
	defer c.mu.Unlock()
	k, ok := c.servers[h.server]
	if !ok {
		k.twoKeys = h.twoKeys
	}
	k.ports = ports
	c.store(h.server, k)
}
