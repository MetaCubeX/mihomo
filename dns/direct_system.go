package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/component/resolver/hosts"
	"github.com/metacubex/mihomo/log"
	D "github.com/miekg/dns"
)

// This resolver never calls the tunnel, configured nameservers, or SystemResolver
// (the latter has public fallback servers). Each network snapshot owns its cache.
type directSystemResolver struct {
	mu           sync.Mutex
	ipv6         bool
	tunDevice    string
	key          string
	current      *Resolver
	snapshot     systemDNSSnapshot
	readSnapshot func(context.Context) (systemDNSSnapshot, error)
}

type systemDNSSnapshot struct {
	key              string
	defaultInterface string
	resolvers        []systemDNSRoute
	search           []string
	localAddresses   []netip.Addr
}

type systemDNSRoute struct {
	domain      string
	servers     []string
	iface       string
	port        string
	order       int
	mdns        bool
	primary     bool
	unavailable string
}

func NewDirectSystemResolver(ipv6 bool, tunDevice string) resolver.Resolver {
	return &directSystemResolver{ipv6: ipv6, tunDevice: tunDevice, readSnapshot: readSystemDNSSnapshot}
}

func (r *directSystemResolver) get(ctx context.Context) (*Resolver, systemDNSSnapshot, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	// Read before consulting the answer cache, including on cache hits. A network
	// change cannot reuse addresses learned on the previous network.
	snapshot, err := r.readSnapshot(ctx)
	if err != nil {
		return nil, snapshot, fmt.Errorf("DIRECT system DNS configuration: %w", err)
	}
	if r.current == nil || r.key != snapshot.key {
		r.current = &Resolver{ipv6: r.ipv6, cache: (Config{}).newCache(), main: []dnsClient{
			&directSystemClient{snapshot: snapshot, tunDevice: r.tunDevice},
		}}
		r.key, r.snapshot = snapshot.key, snapshot
		log.Debugln("[DIRECT-DNS] system network changed; using a fresh independent cache (interface %s)", snapshot.defaultInterface)
	}
	return r.current, r.snapshot, nil
}

func (r *directSystemResolver) lookup(ctx context.Context, host string, family int) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if family == 4 && !ip.Is4() || family == 6 && !ip.Is6() {
			return nil, resolver.ErrIPVersion
		}
		return []netip.Addr{ip}, nil
	}
	// /etc/hosts is part of system resolution, independently of proxy DNS settings.
	static, _ := hosts.LookupStaticHost(host)
	var ips []netip.Addr
	for _, value := range static {
		if ip, err := netip.ParseAddr(value); err == nil && (family == 0 || family == 4 && ip.Is4() || family == 6 && ip.Is6()) {
			ips = append(ips, ip.Unmap())
		}
	}
	if len(ips) > 0 {
		return ips, nil
	}
	rr, snapshot, err := r.get(ctx)
	if err != nil {
		return nil, err
	}
	candidates := []string{host}
	if !strings.Contains(host, ".") {
		candidates = nil
		for _, suffix := range snapshot.search {
			candidates = append(candidates, host+"."+suffix)
		}
		candidates = append(candidates, host)
	}
	for _, candidate := range candidates {
		switch family {
		case 4:
			ips, err = rr.LookupIPv4(ctx, candidate)
		case 6:
			ips, err = rr.LookupIPv6(ctx, candidate)
		default:
			ips, err = rr.LookupIP(ctx, candidate)
		}
		if err == nil && len(ips) > 0 {
			return ips, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	if err == nil {
		err = resolver.ErrIPNotFound
	}
	return nil, err
}

func (r *directSystemResolver) LookupIP(ctx context.Context, host string) ([]netip.Addr, error) {
	if !r.ipv6 {
		return r.lookup(ctx, host, 4)
	}
	return r.lookup(ctx, host, 0)
}
func (r *directSystemResolver) LookupIPv4(ctx context.Context, host string) ([]netip.Addr, error) {
	return r.lookup(ctx, host, 4)
}
func (r *directSystemResolver) LookupIPv6(ctx context.Context, host string) ([]netip.Addr, error) {
	if !r.ipv6 {
		return nil, resolver.ErrIPv6Disabled
	}
	return r.lookup(ctx, host, 6)
}
func (r *directSystemResolver) ResolveECH(ctx context.Context, host string) ([]byte, error) {
	rr, _, err := r.get(ctx)
	if err != nil {
		return nil, err
	}
	return rr.ResolveECH(ctx, host)
}
func (r *directSystemResolver) ExchangeContext(ctx context.Context, msg *D.Msg) (*D.Msg, error) {
	rr, _, err := r.get(ctx)
	if err != nil {
		return nil, err
	}
	return rr.ExchangeContext(ctx, msg)
}
func (r *directSystemResolver) Invalid() bool { return true } // usable even when system DNS fails; never fall back
func (r *directSystemResolver) ClearCache() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.current = nil
}
func (r *directSystemResolver) ResetConnection() { r.ClearCache() }

type directSystemClient struct {
	snapshot  systemDNSSnapshot
	tunDevice string
}

func (c *directSystemClient) Address() string  { return "DIRECT-system" }
func (c *directSystemClient) ResetConnection() {}

func (s systemDNSSnapshot) route(host string) (systemDNSRoute, error) {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	best, specificity := -1, -1
	for i, route := range s.resolvers {
		domain := strings.ToLower(strings.Trim(route.domain, "."))
		match := 0
		if domain != "" && (host == domain || strings.HasSuffix(host, "."+domain)) {
			match = len(domain)
		} else if !route.primary && domain != "" {
			continue
		}
		if match > specificity || match == specificity && best >= 0 && route.order < s.resolvers[best].order {
			best, specificity = i, match
		}
	}
	if best < 0 {
		return systemDNSRoute{}, errors.New("no system resolver for domain")
	}
	route := s.resolvers[best]
	if route.iface == "" {
		route.iface = s.defaultInterface
	}
	if route.port == "" {
		route.port = "53"
	}
	return route, nil
}

func (c *directSystemClient) ExchangeContext(ctx context.Context, msg *D.Msg) (*D.Msg, error) {
	if len(msg.Question) != 1 {
		return nil, errors.New("DIRECT system DNS requires one question")
	}
	route, err := c.snapshot.route(msg.Question[0].Name)
	if err != nil {
		return nil, err
	}
	if route.unavailable != "" {
		return nil, errors.New(route.unavailable)
	}
	if route.iface == "" || route.iface == c.tunDevice {
		return nil, errors.New("DIRECT system DNS has no safe egress interface")
	}
	if route.mdns {
		return exchangeSystemMDNS(ctx, msg, route.iface)
	}
	if len(route.servers) == 0 {
		return nil, errors.New("no system nameservers; refusing public DNS fallback")
	}
	var lastErr error
	// Keep the system's server order; don't race unrelated DNS servers.
	for _, server := range route.servers {
		ip, err := netip.ParseAddr(server)
		local := false
		for _, addr := range c.snapshot.localAddresses {
			if addr.Unmap() == ip.WithZone("").Unmap() {
				local = true
				break
			}
		}
		if err != nil || local || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || resolver.IsFakeIP(ip) || resolver.IsSystemDnsBlacklisted(server) {
			lastErr = fmt.Errorf("unsafe system DNS server %q; refusing possible DNS loop", server)
			continue
		}
		if ip.Is6() && ip.IsLinkLocalUnicast() && ip.Zone() == "" {
			ip = ip.WithZone(route.iface)
		}
		address := net.JoinHostPort(ip.String(), route.port)
		queryCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		answer, err := exchangeBoundDNS(queryCtx, msg, address, route.iface)
		cancel()
		if err == nil && answer.Rcode != D.RcodeServerFailure && answer.Rcode != D.RcodeRefused {
			log.Debugln("[DIRECT-DNS] %s %s via system %s on %s --> %s", msg.Question[0].Name, D.TypeToString[msg.Question[0].Qtype], address, route.iface, msgToLogString(answer))
			return answer, nil
		}
		if err == nil {
			err = fmt.Errorf("system DNS response: %s", D.RcodeToString[answer.Rcode])
		}
		lastErr = err
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return nil, fmt.Errorf("DIRECT system DNS failed: %w", lastErr)
}

func exchangeBoundDNS(ctx context.Context, msg *D.Msg, address, iface string) (*D.Msg, error) {
	for _, network := range []string{"udp", "tcp"} {
		conn, err := dialSystemDNS(ctx, network, address, iface)
		if err != nil {
			return nil, err
		}
		stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
		client := &D.Client{Net: network, Timeout: 2 * time.Second, UDPSize: 4096}
		answer, _, err := client.ExchangeWithConnContext(ctx, msg, &D.Conn{Conn: conn, UDPSize: 4096})
		stop()
		_ = conn.Close()
		if err != nil {
			return nil, err
		}
		if !answer.Truncated {
			return answer, nil
		}
	}
	return nil, errors.New("system DNS response is truncated over TCP")
}
