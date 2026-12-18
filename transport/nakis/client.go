package nakis

import (
	"context"
	"errors"
	"io"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/tls"

	"github.com/metacubex/mihomo/transport/nakis/internal/autotune"
	"github.com/metacubex/mihomo/transport/nakis/internal/doh"
	"github.com/metacubex/mihomo/transport/nakis/internal/nmux"
	"github.com/metacubex/mihomo/transport/nakis/internal/protocol"
	"github.com/metacubex/mihomo/transport/nakis/internal/race"
)

type ClientConfig struct {
	Server      []string
	UUID        string
	SNI         string
	Pins        []string
	ECHConfig   []byte
	DialContext func(ctx context.Context, network, address string) (net.Conn, error)
	DoH         []string

	MaxCarriers int
	MaxStreams  int
	Window      int
	MaxWindow   int
	SendPack    int
	SendTail    int
	ShapeUp     [][2]int
}

type carrier struct {
	sess     *nmux.Session
	seq      uint64
	reserved atomic.Int32
	opened   time.Time
}

func (c *carrier) alive() bool { return c.sess != nil && c.sess.Err() == nil }

type furPool struct {
	maxCarriers int
	maxStreams  int
	mu          sync.Mutex
	all         []*carrier
	closed      bool
	seq         atomic.Uint64
	changed     chan struct{}
	onAdd       func(*carrier)
}

func newFurPool(maxCarriers, maxStreams int) *furPool {
	return &furPool{maxCarriers: maxCarriers, maxStreams: maxStreams, changed: make(chan struct{})}
}

func (p *furPool) notifyLocked() {
	if p.changed == nil {
		p.changed = make(chan struct{})
		return
	}
	close(p.changed)
	p.changed = make(chan struct{})
}

func (p *furPool) notify() {
	p.mu.Lock()
	p.notifyLocked()
	p.mu.Unlock()
}

func (p *furPool) waitCh() <-chan struct{} {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.changed
}

func (p *furPool) add(c *carrier) bool {
	if c == nil {
		return false
	}
	c.seq = p.seq.Add(1)
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		_ = c.sess.Close()
		return false
	}
	live := p.all[:0]
	for _, old := range p.all {
		if old.alive() {
			live = append(live, old)
		} else {
			_ = old.sess.Close()
		}
	}
	p.all = live
	if len(p.all) >= p.maxCarriers {
		for i, old := range p.all {
			if old.sess.NumStreams() == 0 && old.reserved.Load() == 0 {
				p.all = append(p.all[:i], p.all[i+1:]...)
				_ = old.sess.Close()
				break
			}
		}
	}
	if len(p.all) >= p.maxCarriers {
		p.mu.Unlock()
		_ = c.sess.Close()
		return false
	}
	p.all = append(p.all, c)
	onAdd := p.onAdd
	p.notifyLocked()
	p.mu.Unlock()
	if onAdd != nil {
		go onAdd(c)
	}
	return true
}

func (p *furPool) pick() *carrier {
	p.mu.Lock()
	defer p.mu.Unlock()
	var best, fallback *carrier
	var bestWait, fallbackWait time.Duration
	var bestRTT time.Duration
	for _, c := range p.all {
		if !c.alive() || c.sess.Draining() {
			continue
		}
		if c.sess.NumStreams()+int(c.reserved.Load()) >= p.maxStreams {
			continue
		}
		r := c.sess.RTT()
		if r > 0 && (bestRTT == 0 || r < bestRTT) {
			bestRTT = r
		}
	}
	for _, c := range p.all {
		if !c.alive() || c.sess.Draining() {
			continue
		}
		n := c.sess.NumStreams() + int(c.reserved.Load())
		if n >= p.maxStreams {
			continue
		}
		rtt := c.sess.RTT()
		if rtt <= 0 {
			rtt = 100 * time.Millisecond
		}
		wait := rtt + time.Duration(n)*rtt/4
		if fallback == nil || wait < fallbackWait {
			fallback, fallbackWait = c, wait
		}
		if bestRTT > 0 && rtt > bestRTT*3/2+50*time.Millisecond {
			continue
		}
		if best == nil || wait < bestWait || (wait == bestWait && c.seq > best.seq) {
			best, bestWait = c, wait
		}
	}
	if best == nil {
		best = fallback
	}
	if best != nil {
		best.reserved.Add(1)
	}
	return best
}

func (p *furPool) drop(c *carrier) {
	p.mu.Lock()
	for i, x := range p.all {
		if x == c {
			p.all = append(p.all[:i], p.all[i+1:]...)
			break
		}
	}
	p.notifyLocked()
	p.mu.Unlock()
	_ = c.sess.Close()
}

func (p *furPool) counts() (total, idle int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	live := p.all[:0]
	for _, c := range p.all {
		if !c.alive() {
			_ = c.sess.Close()
			continue
		}
		live = append(live, c)
		if c.sess.NumStreams() == 0 && c.reserved.Load() == 0 {
			idle++
		}
	}
	p.all = live
	return len(live), idle
}

func (p *furPool) sweep(maxAge time.Duration) {
	var stale []*carrier
	p.mu.Lock()
	now := time.Now()
	live := p.all[:0]
	for _, c := range p.all {
		if !c.alive() {
			stale = append(stale, c)
			continue
		}
		if c.sess.NumStreams() == 0 && c.reserved.Load() == 0 && now.Sub(c.opened) > maxAge {
			stale = append(stale, c)
			continue
		}
		live = append(live, c)
	}
	changed := len(stale) > 0
	p.all = live
	if changed {
		p.notifyLocked()
	}
	p.mu.Unlock()
	for _, c := range stale {
		_ = c.sess.Close()
	}
}

func (p *furPool) closeAll() {
	p.mu.Lock()
	p.closed = true
	p.notifyLocked()
	all := p.all
	p.all = nil
	p.mu.Unlock()
	for _, c := range all {
		_ = c.sess.Close()
	}
}

type scoreCard struct {
	lat       int64
	fails     int
	coolUntil time.Time
}

type tuning struct {
	poolHi int
	raceN  int
}

type Client struct {
	cfg     ClientConfig
	id      []byte
	tlsCfg  *tls.Config
	muxOpts nmux.Options
	tuner   *autotune.Machine
	doh     *doh.Resolver
	pool    *furPool

	ctx     context.Context
	cancel  context.CancelFunc
	loop    sync.WaitGroup
	kick    chan struct{}
	started sync.Once
	closed  atomic.Bool

	mu       sync.Mutex
	want     int
	used     int
	miss     int
	calm     int
	fails    int
	flying   int
	hold     time.Time
	hits     uint64
	misses   uint64
	book     map[string]*scoreCard
	rtt      int64
	tuneLap  int
	tuneNow  atomic.Pointer[tuning]
	tuneFast tuning
	tuneMid  tuning
	tuneSlow tuning

	smu     sync.Mutex
	active  map[io.Closer]struct{}
	closing bool
}

func ParseUUID(s string) ([]byte, error) { return protocol.ParseUUID(s) }

func NewClient(cfg ClientConfig) (*Client, error) {
	id, err := protocol.ParseUUID(cfg.UUID)
	if err != nil {
		return nil, err
	}
	if cfg.DialContext == nil {
		return nil, errors.New("nakis: no dialer")
	}
	servers := make([]string, 0, len(cfg.Server))
	seen := map[string]bool{}
	for _, item := range cfg.Server {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(item); err != nil {
			return nil, err
		}
		if !seen[item] {
			seen[item] = true
			servers = append(servers, item)
		}
	}
	if len(servers) == 0 {
		return nil, errors.New("nakis: server is required")
	}
	cfg.Server = servers
	if cfg.MaxCarriers == 0 {
		cfg.MaxCarriers = DefaultMaxCarriers
	}
	if cfg.MaxCarriers < 1 || cfg.MaxCarriers > 256 {
		return nil, errors.New("max_carriers must be 1-256")
	}
	if cfg.MaxStreams == 0 {
		cfg.MaxStreams = DefaultMaxStreamsClient
	}
	if cfg.Window == 0 {
		cfg.Window = DefaultWindow
	}
	if cfg.MaxWindow == 0 {
		cfg.MaxWindow = DefaultMaxWindow
	}
	if cfg.SendPack == 0 {
		cfg.SendPack = DefaultSendPackClient
	}
	if cfg.SendTail == 0 {
		cfg.SendTail = DefaultSendTail
	}
	if err := checkShape(cfg.ShapeUp); err != nil {
		return nil, err
	}
	cfg.MaxStreams, cfg.Window, cfg.MaxWindow, cfg.SendPack, cfg.SendTail = clampStreamConfig(cfg.MaxStreams, cfg.Window, cfg.MaxWindow, cfg.SendPack, cfg.SendTail)
	tlsCfg, err := BuildClientTLS(TLSClientOptions{ServerName: cfg.SNI, Pins: cfg.Pins, ECHConfig: cfg.ECHConfig})
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	c := &Client{
		cfg:    cfg,
		id:     id,
		tlsCfg: tlsCfg,
		pool:   newFurPool(cfg.MaxCarriers, cfg.MaxStreams),
		ctx:    ctx,
		cancel: cancel,
		kick:   make(chan struct{}, 1),
		want:   min(cfg.MaxCarriers, 2),
		active: map[io.Closer]struct{}{},
		book:   map[string]*scoreCard{},
	}
	c.tuner = autotune.New(boundsFor(cfg.MaxStreams, cfg.Window, cfg.MaxWindow, cfg.SendPack))
	c.muxOpts = buildMuxOptions(true, cfg.MaxStreams, cfg.Window, cfg.MaxWindow, cfg.SendPack, cfg.SendTail, cfg.ShapeUp, c.tuner)
	if len(cfg.DoH) > 0 {
		c.doh = doh.New(cfg.DoH)
	}
	c.tuneFast = tuning{poolHi: cfg.MaxCarriers, raceN: 10}
	c.tuneMid = tuning{poolHi: cfg.MaxCarriers, raceN: 3}
	c.tuneSlow = tuning{poolHi: min(cfg.MaxCarriers, 10), raceN: 3}
	mid := c.tuneMid
	c.tuneNow.Store(&mid)
	return c, nil
}

func (c *Client) ensure() {
	c.started.Do(func() {
		c.loop.Add(1)
		go func() {
			defer c.loop.Done()
			tk := time.NewTicker(time.Second)
			defer tk.Stop()
			for {
				select {
				case <-c.ctx.Done():
					return
				case <-c.kick:
				case <-tk.C:
					c.tick()
				}
				c.topUp()
			}
		}()
		c.poke()
	})
}

func (c *Client) poke() {
	select {
	case c.kick <- struct{}{}:
	default:
	}
}

func (c *Client) Close() error {
	if !c.closed.CompareAndSwap(false, true) {
		return nil
	}
	c.cancel()
	c.smu.Lock()
	c.closing = true
	act := make([]io.Closer, 0, len(c.active))
	for x := range c.active {
		act = append(act, x)
	}
	c.smu.Unlock()
	for _, x := range act {
		_ = x.Close()
	}
	c.pool.closeAll()
	done := make(chan struct{})
	go func() {
		c.loop.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}
	return nil
}

func (c *Client) track(x io.Closer) bool {
	c.smu.Lock()
	defer c.smu.Unlock()
	if c.closing {
		return false
	}
	c.active[x] = struct{}{}
	return true
}

func (c *Client) untrack(x io.Closer) {
	c.smu.Lock()
	delete(c.active, x)
	c.smu.Unlock()
	c.pool.notify()
}

func (c *Client) topUp() {
	total, idle := c.pool.counts()
	c.mu.Lock()
	if time.Now().Before(c.hold) {
		c.mu.Unlock()
		return
	}
	target := min(c.want, c.cfg.MaxCarriers)
	n := target - total
	if n == 0 && idle == 0 && total < c.cfg.MaxCarriers {
		n = 1
	}
	if n > 16-c.flying {
		n = 16 - c.flying
	}
	if n <= 0 {
		c.mu.Unlock()
		return
	}
	c.flying += n
	c.mu.Unlock()
	for i := 0; i < n; i++ {
		go c.spawn()
	}
}

func (c *Client) spawn() {
	car, err := c.race(c.ctx, c.tuneNow.Load().raceN, false)
	c.mu.Lock()
	c.flying--
	if err != nil {
		c.fails++
		c.hold = time.Now().Add(500 * time.Millisecond << uint(min(c.fails, 6)))
	} else {
		c.fails = 0
	}
	c.mu.Unlock()
	if err != nil {
		if c.ctx.Err() == nil {
			log.Debugln("[Nakis] failed to open a carrier: %v", err)
		}
		return
	}
	if !c.pool.add(car) {
		_ = car.sess.Close()
	}
}

func (c *Client) candidates(ctx context.Context) []string {
	var out []string
	for _, srv := range c.cfg.Server {
		host, port, err := net.SplitHostPort(srv)
		if err != nil {
			continue
		}
		if c.doh != nil && net.ParseIP(host) == nil {
			ips, err := c.doh.Lookup(ctx, host)
			if err == nil && len(ips) > 0 {
				for _, ip := range ips {
					out = append(out, net.JoinHostPort(ip.String(), port))
				}
				continue
			}
		}
		out = append(out, net.JoinHostPort(host, port))
	}
	if len(out) == 0 {
		out = append(out, c.cfg.Server...)
	}
	c.mu.Lock()
	costs := make(map[string]int64, len(out))
	now := time.Now()
	for _, a := range out {
		card := c.book[a]
		switch {
		case card == nil:
			costs[a] = int64(100 * time.Millisecond)
		case now.Before(card.coolUntil):
			costs[a] = card.lat + int64(2*time.Second)
		case card.lat > 0:
			costs[a] = card.lat
		default:
			costs[a] = int64(100 * time.Millisecond)
		}
	}
	c.mu.Unlock()
	sort.SliceStable(out, func(i, j int) bool { return costs[out[i]] < costs[out[j]] })
	return out
}

func (c *Client) grade(addr string, d time.Duration, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	card := c.book[addr]
	if card == nil {
		if len(c.book) >= 4096 {
			for k := range c.book {
				delete(c.book, k)
				break
			}
		}
		card = &scoreCard{}
		c.book[addr] = card
	}
	if !ok {
		card.fails = min(card.fails+1, 10)
		card.coolUntil = time.Now().Add(min(time.Duration(card.fails)*2*time.Second, time.Minute))
		card.lat = min(card.lat*2+int64(time.Second), int64(30*time.Second))
		return
	}
	card.fails = 0
	card.coolUntil = time.Time{}
	if card.lat == 0 || card.lat >= int64(time.Second) {
		card.lat = int64(d)
	} else {
		card.lat += (int64(d) - card.lat) / 4
	}
	if d > 0 {
		if c.rtt == 0 {
			c.rtt = int64(d)
		} else {
			c.rtt += (int64(d) - c.rtt) / 8
		}
	}
}

func (c *Client) avgRTT() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.rtt
}

func (c *Client) dialOne(ctx context.Context, addr string) (*carrier, error) {
	dctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	conn, err := c.cfg.DialContext(dctx, "tcp", addr)
	cancel()
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(handshakeTimeout)
	_ = conn.SetDeadline(deadline)
	tc := tls.Client(conn, c.tlsCfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		c.grade(addr, 0, false)
		return nil, err
	}
	bind, err := bindOf(tc.ConnectionState())
	if err != nil {
		_ = tc.Close()
		c.grade(addr, 0, false)
		return nil, err
	}
	if _, err := tc.Write(protocol.AuthHello(c.id, bind)); err != nil {
		_ = tc.Close()
		c.grade(addr, 0, false)
		return nil, err
	}
	var ack [2]byte
	if _, err := io.ReadFull(tc, ack[:]); err != nil {
		_ = tc.Close()
		c.grade(addr, 0, false)
		return nil, err
	}
	if ack[0] != protocol.AuthVersion || ack[1] != 0 {
		_ = tc.Close()
		c.grade(addr, 0, false)
		return nil, errors.New("nakis: auth rejected")
	}
	_ = tc.SetDeadline(time.Time{})
	start := time.Now()
	sess := nmux.ClientWith(tc, c.muxOpts)
	c.grade(addr, time.Since(start), true)
	return &carrier{sess: sess, opened: time.Now()}, nil
}

func (c *Client) race(ctx context.Context, width int, adopt bool) (*carrier, error) {
	cands := c.candidates(ctx)
	if width > 0 && len(cands) > width {
		cands = cands[:width]
	}
	if len(cands) == 0 {
		return nil, errors.New("nakis: no server candidates")
	}
	car, err := race.First(ctx, len(cands), 50*time.Millisecond, func(rctx context.Context, i int) (*carrier, error) {
		car, err := c.dialOne(rctx, cands[i])
		if err != nil {
			return nil, err
		}
		return car, nil
	}, func(lost *carrier) {
		if lost == nil || lost.sess == nil {
			return
		}
		if adopt && c.pool.add(lost) {
			return
		}
		_ = lost.sess.Close()
	})
	if err != nil {
		return nil, err
	}
	return car, nil
}

func (c *Client) lease(ctx context.Context) (*carrier, error) {
	for {
		if car := c.pool.pick(); car != nil {
			c.mu.Lock()
			c.hits++
			c.mu.Unlock()
			return car, nil
		}
		total, _ := c.pool.counts()
		if total >= c.cfg.MaxCarriers {
			ch := c.pool.waitCh()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-c.ctx.Done():
				return nil, c.ctx.Err()
			case <-ch:
			}
			continue
		}
		c.mu.Lock()
		c.miss++
		c.misses++
		c.mu.Unlock()
		car, err := c.race(ctx, c.tuneNow.Load().raceN, true)
		if err != nil {
			return nil, err
		}
		if !c.pool.add(car) {
			_ = car.sess.Close()
			ch := c.pool.waitCh()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-c.ctx.Done():
				return nil, c.ctx.Err()
			case <-ch:
			}
			continue
		}
		car.reserved.Add(1)
		return car, nil
	}
}

func (c *Client) openStream(ctx context.Context, kind byte, addr []byte) (*nmux.Stream, *carrier, error) {
	var last error
	for i := 0; i < 2; i++ {
		car, err := c.lease(ctx)
		if err != nil {
			return nil, nil, err
		}
		st, err := car.sess.Open(kind, addr)
		car.reserved.Add(-1)
		if err == nil {
			c.poke()
			return st, car, nil
		}
		last = err
		c.pool.drop(car)
	}
	return nil, nil, last
}

func (c *Client) tick() {
	c.mu.Lock()
	need := c.used + 1
	c.used = 0
	prev := c.want
	switch {
	case c.miss > 0:
		c.want += max(c.miss*4, 4)
		c.calm = 0
	case need > c.want:
		c.want = need + need/2
		c.calm = 0
	default:
		c.calm++
		if c.calm >= 10 && c.want > min(2, c.cfg.MaxCarriers) && c.want > need*2 {
			c.want = max(c.want-c.want/8, min(2, c.cfg.MaxCarriers))
			c.calm = 0
		}
	}
	c.want = min(max(c.want, min(2, c.cfg.MaxCarriers)), min(c.tuneNow.Load().poolHi, c.cfg.MaxCarriers))
	c.miss = 0
	_ = prev
	c.mu.Unlock()
	c.pool.sweep(45 * time.Second)
	c.retune()
}

func (c *Client) retune() {
	c.mu.Lock()
	c.tuneLap++
	if c.tuneLap < 3 {
		c.mu.Unlock()
		return
	}
	c.tuneLap = 0
	fails := c.fails
	hits, misses := c.hits, c.misses
	c.mu.Unlock()
	total := int(hits + misses)
	rate := -1.0
	if total >= 8 {
		rate = float64(hits) / float64(total)
	}
	var goal tuning
	switch {
	case fails >= 3:
		goal = c.tuneFast
	case total < 8:
		goal = c.tuneMid
	case rate < 0.5:
		goal = c.tuneFast
	case fails == 0 && rate > 0.9 && c.avgRTT() > 0 && c.avgRTT() < int64(300*time.Millisecond):
		goal = c.tuneSlow
	default:
		goal = c.tuneMid
	}
	cur := c.tuneNow.Load()
	next := tuning{poolHi: approach(cur.poolHi, goal.poolHi), raceN: approach(cur.raceN, goal.raceN)}
	floorHi := min(6, c.cfg.MaxCarriers)
	next.poolHi = min(max(next.poolHi, floorHi), c.cfg.MaxCarriers)
	next.raceN = clamp(next.raceN, 2, 12)
	c.tuneNow.Store(&next)
}

func approach(cur, target int) int {
	step := (target - cur) / 3
	if step == 0 {
		switch {
		case target > cur:
			step = 1
		case target < cur:
			step = -1
		}
	}
	return cur + step
}

func (c *Client) DialTCP(ctx context.Context, host string, port uint16) (net.Conn, error) {
	c.ensure()
	addr, err := protocol.EncodeAddr(host, port)
	if err != nil {
		return nil, err
	}
	actx, cancel := context.WithTimeout(ctx, 10*time.Second)
	st, car, err := c.openStream(actx, nmux.KindStream, addr)
	cancel()
	if err != nil {
		return nil, err
	}
	connCtx, connCancel := context.WithCancel(c.ctx)
	rc := newReplayConn(c, connCtx, connCancel, addr, st, car)
	if !c.track(rc) {
		_ = rc.Abort()
		connCancel()
		return nil, net.ErrClosed
	}
	c.mu.Lock()
	c.used++
	c.mu.Unlock()
	return rc, nil
}

func (c *Client) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	c.ensure()
	addr, err := protocol.EncodeAddr(protocol.UoTHost, 0)
	if err != nil {
		return nil, err
	}
	actx, cancel := context.WithTimeout(ctx, 10*time.Second)
	st, car, err := c.openStream(actx, nmux.KindStream, addr)
	cancel()
	if err != nil {
		return nil, err
	}
	pc := newUoTPacketConn(c, st, car)
	if !c.track(pc) {
		_ = pc.Close()
		return nil, net.ErrClosed
	}
	c.mu.Lock()
	c.used++
	c.mu.Unlock()
	return pc, nil
}
