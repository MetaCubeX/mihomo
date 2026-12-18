package doh

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/metacubex/mihomo/transport/nakis/internal/race"
)

var Servers = []string{
	"https://223.5.5.5/dns-query",
	"https://1.12.12.12/dns-query",
	"https://1.1.1.1/dns-query",
	"https://8.8.8.8/dns-query",
}

const (
	queryStagger = 400 * time.Millisecond
	queryTimeout = 5 * time.Second
	dialStagger  = 250 * time.Millisecond
	minTTL       = time.Minute
	maxTTL       = time.Hour
	failTTL      = 5 * time.Second
	maxCache     = 4096
	padBlock     = 128
)

var errNoAddr = errors.New("doh: no address")

type Resolver struct {
	servers  []string
	fallback bool
	hc       *http.Client
	best     atomic.Int32
	mu       sync.Mutex
	cache    map[string]*entry
}

type entry struct {
	done    chan struct{}
	ips     []netip.Addr
	err     error
	expires time.Time
}

func New(servers []string) *Resolver {
	return newResolver(servers, false)
}

func NewWithSystemFallback(servers []string) *Resolver {
	return newResolver(servers, true)
}

func newResolver(servers []string, fallback bool) *Resolver {
	if len(servers) == 0 {
		servers = Servers
	}
	t := &http.Transport{ForceAttemptHTTP2: true, MaxIdleConnsPerHost: 1, IdleConnTimeout: 2 * time.Minute, TLSHandshakeTimeout: queryTimeout}
	return &Resolver{servers: servers, fallback: fallback, hc: &http.Client{Transport: t, Timeout: queryTimeout}, cache: make(map[string]*entry)}
}

func (r *Resolver) Lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip.Unmap()}, nil
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if r == nil || !strings.Contains(host, ".") || strings.HasSuffix(host, ".local") {
		return system(ctx, host)
	}
	if ips := hostsLookup(host); len(ips) > 0 {
		return ips, nil
	}
	r.mu.Lock()
	e := r.cache[host]
	if e == nil || closed(e.done) && time.Now().After(e.expires) {
		e = &entry{done: make(chan struct{})}
		r.store(host, e)
		r.mu.Unlock()
		e.ips, e.err, e.expires = r.resolve(host)
		close(e.done)
	} else {
		r.mu.Unlock()
	}
	select {
	case <-e.done:
		return e.ips, e.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (r *Resolver) Flush() {
	if r == nil {
		return
	}
	r.mu.Lock()
	for k := range r.cache {
		delete(r.cache, k)
	}
	r.mu.Unlock()
}

func closed(c chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}

func (r *Resolver) store(host string, e *entry) {
	if len(r.cache) >= maxCache {
		now := time.Now()
		for h, v := range r.cache {
			if closed(v.done) && now.After(v.expires) {
				delete(r.cache, h)
			}
		}
		for h := range r.cache {
			if len(r.cache) < maxCache/2 {
				break
			}
			delete(r.cache, h)
		}
	}
	r.cache[host] = e
}

func system(ctx context.Context, host string) ([]netip.Addr, error) {
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	for i, ip := range ips {
		ips[i] = ip.Unmap()
	}
	return ips, err
}

func hostsLookup(host string) []netip.Addr {
	data, err := os.ReadFile("/etc/hosts")
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, line := range strings.Split(string(data), "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		ip, err := netip.ParseAddr(fields[0])
		if err != nil {
			continue
		}
		for _, name := range fields[1:] {
			if strings.EqualFold(strings.TrimSuffix(name, "."), host) {
				out = append(out, ip.Unmap())
			}
		}
	}
	return out
}

func (r *Resolver) resolve(host string) ([]netip.Addr, error, time.Time) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*queryTimeout)
	defer cancel()
	type answer struct {
		ips []netip.Addr
		ttl time.Duration
	}
	best := int(r.best.Load())
	a, err := race.First(ctx, len(r.servers), queryStagger, func(ctx context.Context, i int) (answer, error) {
		s := (best + i) % len(r.servers)
		ips, ttl, err := r.query(ctx, s, host)
		if err != nil {
			return answer{}, err
		}
		if len(ips) == 0 {
			return answer{}, errNoAddr
		}
		r.best.Store(int32(s))
		return answer{ips, ttl}, nil
	}, nil)
	if err != nil {
		if r.fallback {
			ips, serr := system(ctx, host)
			return ips, serr, time.Now().Add(failTTL)
		}
		return nil, err, time.Now().Add(failTTL)
	}
	return a.ips, nil, time.Now().Add(min(max(a.ttl, minTTL), maxTTL))
}

func (r *Resolver) query(ctx context.Context, s int, host string) ([]netip.Addr, time.Duration, error) {
	type one struct {
		ips []netip.Addr
		ttl time.Duration
		rc  string
		err error
	}
	ch := make(chan one, 2)
	for _, qt := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
		go func(qt dnsmessage.Type) {
			defer func() {
				if r := recover(); r != nil {
					ch <- one{err: fmt.Errorf("doh panic: %v", r)}
				}
			}()
			ips, ttl, rc, err := r.queryType(ctx, s, host, qt)
			ch <- one{ips, ttl, rc, err}
		}(qt)
	}
	var out []netip.Addr
	seen := map[netip.Addr]bool{}
	var ttl time.Duration
	var lastErr error
	notFound := 0
	ok := 0
	for i := 0; i < 2; i++ {
		o := <-ch
		if o.err != nil {
			lastErr = o.err
			continue
		}
		if o.rc == "NXDOMAIN" {
			notFound++
			continue
		}
		ok++
		for _, ip := range o.ips {
			if !seen[ip] {
				seen[ip] = true
				out = append(out, ip)
			}
		}
		if o.ttl > 0 && (ttl == 0 || o.ttl < ttl) {
			ttl = o.ttl
		}
	}
	if len(out) == 0 {
		if notFound == 2 {
			return nil, 0, errors.New("doh: NXDOMAIN")
		}
		if lastErr != nil {
			return nil, 0, lastErr
		}
		if ok > 0 {
			return nil, 0, errNoAddr
		}
		return nil, 0, errors.New("doh: empty answer")
	}
	return out, ttl, nil
}

func (r *Resolver) queryType(ctx context.Context, s int, host string, qt dnsmessage.Type) ([]netip.Addr, time.Duration, string, error) {
	name, err := dnsmessage.NewName(host + ".")
	if err != nil {
		return nil, 0, "", err
	}
	pad := (padBlock - (12+len(host)+2+4+11+4)%padBlock) % padBlock
	var opt dnsmessage.ResourceHeader
	opt.SetEDNS0(1232, dnsmessage.RCodeSuccess, false)
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{RecursionDesired: true})
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: name, Type: qt, Class: dnsmessage.ClassINET})
	b.StartAdditionals()
	b.OPTResource(opt, dnsmessage.OPTResource{Options: []dnsmessage.Option{{Code: 12, Data: make([]byte, pad)}}})
	msg, err := b.Finish()
	if err != nil {
		return nil, 0, "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.servers[s]+"?dns="+base64.RawURLEncoding.EncodeToString(msg), nil)
	if err != nil {
		return nil, 0, "", err
	}
	req.Header.Set("Accept", "application/dns-message")
	resp, err := r.hc.Do(req)
	if err != nil {
		return nil, 0, "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, 0, "", err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, 0, "", errors.New("doh: " + resp.Status)
	}
	var p dnsmessage.Parser
	h, err := p.Start(body)
	if err != nil {
		return nil, 0, "", err
	}
	if !h.Response || h.ID != 0 {
		return nil, 0, "", errors.New("doh: bad response header")
	}
	if h.RCode == dnsmessage.RCodeNameError {
		return nil, 0, "NXDOMAIN", nil
	}
	if h.RCode != dnsmessage.RCodeSuccess {
		return nil, 0, "", errors.New("doh: " + h.RCode.String())
	}
	if err := p.SkipAllQuestions(); err != nil {
		return nil, 0, "", err
	}
	var ips []netip.Addr
	ttl := maxTTL
	for {
		rh, err := p.AnswerHeader()
		if err != nil {
			if errors.Is(err, dnsmessage.ErrSectionDone) {
				break
			}
			return nil, 0, "", err
		}
		if rh.Type != qt {
			if err := p.SkipAnswer(); err != nil {
				return nil, 0, "", err
			}
			continue
		}
		if qt == dnsmessage.TypeA {
			a, err := p.AResource()
			if err != nil {
				return nil, 0, "", err
			}
			ips = append(ips, netip.AddrFrom4(a.A))
		} else {
			a, err := p.AAAAResource()
			if err != nil {
				return nil, 0, "", err
			}
			ips = append(ips, netip.AddrFrom16(a.AAAA))
		}
		ttl = min(ttl, time.Duration(rh.TTL)*time.Second)
	}
	return ips, ttl, "", nil
}

const KeepAlive = 5 * time.Minute

func (r *Resolver) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	ips, err := r.Lookup(ctx, host)
	if err != nil {
		return nil, err
	}
	d := net.Dialer{KeepAlive: KeepAlive, Timeout: 10 * time.Second}
	return race.First(ctx, len(ips), dialStagger, func(ctx context.Context, i int) (net.Conn, error) {
		return d.DialContext(ctx, network, net.JoinHostPort(ips[i].String(), port))
	}, func(c net.Conn) { c.Close() })
}

func min[T ~int | ~int64 | ~uint | ~uint64 | ~float64](a T, rest ...T) T {
	for _, b := range rest {
		if b < a {
			a = b
		}
	}
	return a
}

func max[T ~int | ~int64 | ~uint | ~uint64 | ~float64](a T, rest ...T) T {
	for _, b := range rest {
		if b > a {
			a = b
		}
	}
	return a
}
