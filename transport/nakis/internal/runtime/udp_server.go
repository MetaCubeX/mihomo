package runtime

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/transport/nakis/internal/nmux"
	"github.com/metacubex/mihomo/transport/nakis/internal/protocol"
)

const (
	puffCost   = 256 << 10
	puffBudget = 64 << 20
	puffDests  = 32
	puffSocks  = 2048
	puffDeny   = 3 * time.Second
	puffDenyN  = 64
	puffReply  = nmux.MaxPuff
)

var (
	errPuffFull = errors.New("udp association limit reached")
	errPuffDest = errors.New("udp destination limit reached")
	errPuffSock = errors.New("udp socket limit reached")

	puffOpen atomic.Int64
)

func isTimeout(err error) bool {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func (l *Lair) reservePuff() bool {
	for {
		cur := l.puffMem.Load()
		if cur+puffCost > puffBudget {
			return false
		}
		if l.puffMem.CompareAndSwap(cur, cur+puffCost) {
			return true
		}
	}
}

type puffFlow struct {
	host string
	port uint16
}

func (f puffFlow) String() string { return protocol.HostText(f.host, f.port) }

type puffDest struct {
	pc   *net.UDPConn
	flow puffFlow
	mu   sync.Mutex
	addr netip.Addr
	alts []netip.Addr
	last atomic.Int64
	once sync.Once
}

func (d *puffDest) close() {
	d.once.Do(func() {
		_ = d.pc.Close()
		puffOpen.Add(-1)
	})
}

func (d *puffDest) write(data []byte) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	var lastErr error
	if d.addr.IsValid() {
		if _, err := d.pc.WriteToUDPAddrPort(data, netip.AddrPortFrom(d.addr, d.flow.port)); err == nil {
			d.last.Store(time.Now().UnixNano())
			return nil
		} else {
			lastErr = err
		}
	}
	for _, ip := range d.alts {
		if !ip.IsValid() || ip == d.addr {
			continue
		}
		if _, err := d.pc.WriteToUDPAddrPort(data, netip.AddrPortFrom(ip, d.flow.port)); err != nil {
			lastErr = err
			continue
		}
		d.addr = ip
		d.last.Store(time.Now().UnixNano())
		return nil
	}
	if lastErr == nil {
		lastErr = errPuffDest
	}
	return lastErr
}

func (d *puffDest) from(ap netip.AddrPort) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return ap.Port() == d.flow.port && ap.Addr() == d.addr
}

type puff struct {
	st    *nmux.Wisp
	mu    sync.Mutex
	dests map[string]*puffDest
	deny  map[string]time.Time
	last  atomic.Int64
}

func newPuff(st *nmux.Wisp) *puff {
	p := &puff{
		st:    st,
		dests: make(map[string]*puffDest),
		deny:  make(map[string]time.Time),
	}
	p.touch()
	return p
}

func (p *puff) touch() { p.last.Store(time.Now().UnixNano()) }

func (p *puff) alive() bool {
	return time.Since(time.Unix(0, p.last.Load())) < udpIdleDefault
}

func (p *puff) lookup(flow puffFlow) (*puffDest, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	d, ok := p.dests[flow.String()]
	return d, ok
}

func (p *puff) drop(d *puffDest) {
	key := d.flow.String()
	p.mu.Lock()
	if cur, ok := p.dests[key]; ok && cur == d {
		delete(p.dests, key)
	}
	p.mu.Unlock()
	d.close()
}

func (p *puff) barred(flow puffFlow) bool {
	key := flow.String()
	p.mu.Lock()
	defer p.mu.Unlock()
	at, ok := p.deny[key]
	if !ok {
		return false
	}
	if time.Since(at) >= puffDeny {
		delete(p.deny, key)
		return false
	}
	return true
}

func (p *puff) bar(flow puffFlow) {
	key := flow.String()
	p.mu.Lock()
	if len(p.deny) >= puffDenyN {
		for k := range p.deny {
			delete(p.deny, k)
		}
	}
	p.deny[key] = time.Now()
	p.mu.Unlock()
}

func (p *puff) evict() *puffDest {
	var victim *puffDest
	var oldest int64
	for _, d := range p.dests {
		at := d.last.Load()
		if victim == nil || at < oldest {
			victim, oldest = d, at
		}
	}
	if victim != nil {
		delete(p.dests, victim.flow.String())
	}
	return victim
}

func (p *puff) ensure(flow puffFlow, alts []netip.Addr) (*puffDest, error) {
	if len(alts) == 0 {
		return nil, errPuffDest
	}
	if puffOpen.Load() >= puffSocks {
		return nil, errPuffSock
	}
	pc, err := net.ListenUDP("udp", &net.UDPAddr{})
	if err != nil {
		return nil, err
	}
	puffOpen.Add(1)
	d := &puffDest{pc: pc, flow: flow, addr: alts[0], alts: alts[1:]}
	d.last.Store(time.Now().UnixNano())
	var victim *puffDest
	p.mu.Lock()
	if cur, ok := p.dests[flow.String()]; ok {
		p.mu.Unlock()
		d.close()
		return cur, nil
	}
	if len(p.dests) >= puffDests {
		victim = p.evict()
	}
	p.dests[flow.String()] = d
	p.mu.Unlock()
	if victim != nil {
		victim.close()
	}
	go p.replyLoop(d)
	return d, nil
}

func (p *puff) replyLoop(d *puffDest) {
	buf := make([]byte, puffReply+256)
	for {
		wait := time.Until(time.Unix(0, p.last.Load()).Add(udpIdleDefault))
		if wait <= 0 {
			p.drop(d)
			return
		}
		_ = d.pc.SetReadDeadline(time.Now().Add(wait))
		n, from, err := d.pc.ReadFromUDP(buf)
		if err != nil {
			if _, ok := p.lookup(d.flow); !ok {
				return
			}
			if isTimeout(err) {
				continue
			}
			p.drop(d)
			return
		}
		d.last.Store(time.Now().UnixNano())
		p.touch()
		ap := from.AddrPort()
		ap = netip.AddrPortFrom(ap.Addr().WithZone("").Unmap(), ap.Port())
		if !d.from(ap) {
			continue
		}
		rec, err := protocol.PackPuff(d.flow.host, d.flow.port, buf[:n])
		if err != nil || len(rec) > nmux.MaxPuff {
			continue
		}
		if err := p.st.WritePuff(rec); err != nil {
			p.drop(d)
			return
		}
	}
}

func (p *puff) close() {
	p.mu.Lock()
	list := make([]*puffDest, 0, len(p.dests))
	for _, d := range p.dests {
		list = append(list, d)
	}
	for k := range p.dests {
		delete(p.dests, k)
	}
	for k := range p.deny {
		delete(p.deny, k)
	}
	p.mu.Unlock()
	for _, d := range list {
		d.close()
	}
}

func (l *Lair) puffTargets(ctx context.Context, host string) []netip.Addr {
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.WithZone("").Unmap()
		if blockedAddr(ip) {
			return nil
		}
		return []netip.Addr{ip}
	}
	rctx, cancel := context.WithTimeout(ctx, serverDialTimeout)
	defer cancel()
	list, err := l.names.Find(rctx, host)
	if err != nil {
		return nil
	}
	var v4, v6 []netip.Addr
	seen := make(map[netip.Addr]bool, len(list))
	for _, item := range list {
		ip, err := netip.ParseAddr(item)
		if err != nil {
			continue
		}
		ip = ip.WithZone("").Unmap()
		if seen[ip] || blockedAddr(ip) {
			continue
		}
		seen[ip] = true
		if ip.Is4() {
			v4 = append(v4, ip)
		} else {
			v6 = append(v6, ip)
		}
	}
	out := append(v4, v6...)
	if len(out) > dialWidth {
		out = out[:dialWidth]
	}
	return out
}

func (l *Lair) handlePuff(ctx context.Context, st *nmux.Wisp) {
	if len(st.Addr()) != 0 {
		_ = st.WritePuff(protocol.Yelp(0, "bad request"))
		return
	}
	if !l.reservePuff() {
		_ = st.WritePuff(protocol.Yelp(0, errPuffFull.Error()))
		return
	}
	defer l.puffMem.Add(-puffCost)
	p := newPuff(st)
	defer p.close()
	if err := st.WritePuff([]byte{protocol.Cozy}); err != nil {
		return
	}
	for {
		_ = st.SetReadDeadline(time.Unix(0, p.last.Load()).Add(udpIdleDefault))
		rec, err := st.ReadPuff()
		if err != nil {
			if isTimeout(err) && p.alive() {
				continue
			}
			return
		}
		p.touch()
		host, port, data, err := protocol.UnpackPuff(rec)
		if err != nil || port == 0 || len(data) == 0 {
			continue
		}
		flow := puffFlow{host: host, port: port}
		d, ok := p.lookup(flow)
		if !ok {
			if p.barred(flow) {
				continue
			}
			d, err = p.ensure(flow, l.puffTargets(ctx, host))
			if err != nil {
				p.bar(flow)
				continue
			}
		}
		if err := d.write(data); err != nil && !isTimeout(err) {
			p.drop(d)
			p.bar(flow)
		}
	}
}
