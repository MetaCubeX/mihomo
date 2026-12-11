package nakis

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/transport/nakis/enc"
	"github.com/metacubex/mihomo/transport/nakis/ws"

	"github.com/metacubex/mihomo/transport/nakis/mux"
	"github.com/metacubex/tls"
)

type ClientConfig struct {
	Server      []string
	UUID        string
	TLS         bool
	SNI         string
	SkipVerify  bool
	Pins        []string
	ALPN        []string
	Certificate string
	PrivateKey  string
	ECH         func(ctx context.Context) ([]byte, error)
	DialContext func(ctx context.Context, network, address string) (net.Conn, error)

	RaceCount        int
	PoolLo           int
	PoolHi           int
	PoolMaxAge       time.Duration
	PoolMaxUses      int
	DialTimeout      time.Duration
	HandshakeTimeout time.Duration

	SendPack  int
	SendTail  int
	SendQuiet int
	ShapeUp   [][2]int
	ShapeWait time.Duration

	HalfCloseTimeout time.Duration
	Transport        string
	Security         string
	WSPath           string
	WSHost           string
	Mux              mux.Config

	noWarm bool
}

type SessionConfig struct {
	SendPack         int
	SendTail         int
	SendQuiet        int
	ShapeUp          [][2]int
	ShapeWait        time.Duration
	HalfCloseTimeout time.Duration
	DrainWindow      time.Duration
}

func (s *SessionConfig) flight(client, inner bool, first int) (plan []Range, pad bool, fill time.Duration) {
	if client && len(s.ShapeUp) > 0 {
		plan = make([]Range, len(s.ShapeUp))
		for i, r := range s.ShapeUp {
			plan[i] = Range{Min: r[0], Max: r[1]}
		}
		if plan[0].Min < first {
			plan[0].Min = first
		}
		if plan[0].Max < plan[0].Min {
			plan[0].Max = plan[0].Min
		}
		return plan, false, s.ShapeWait
	}
	return personaPlan(client, inner, first), true, personaFill
}

type tuning struct {
	poolHi int
	raceN  int
}

type Client struct {
	cfg    ClientConfig
	sess   SessionConfig
	id     []byte
	tlsCfg *tls.Config

	pool *purrPool
	sem  chan struct{}
	kick chan struct{}

	ctx    context.Context
	cancel context.CancelFunc
	loop   sync.WaitGroup
	start  sync.Once
	closed atomic.Bool

	tuneNow  atomic.Pointer[tuning]
	tuneMid  tuning
	tuneFast tuning
	tuneSlow tuning

	mu      sync.Mutex
	want    int
	flying  int
	used    int
	miss    int
	calm    int
	fails   int
	hold    time.Time
	hits    uint64
	misses  uint64
	tuneLap int
	hinted  atomic.Int64
	book    map[string]*scoreCard
	rtt     int64

	transport string
	security  string
	wsPath    string
	wsHost    string
	enc       *enc.Client
	mainMux   *muxLink
	udpMux    *muxLink

	smu     sync.Mutex
	active  map[*Tunnel]struct{}
	closing bool
}

type clientConn struct {
	*Client
	*session
	uses int
	once sync.Once
}

func (c *clientConn) Close() error {
	c.once.Do(func() {
		c.session.Close()
		c.Client.release(c.session.tun, c.uses, c.session.Reusable())
	})
	return nil
}

func NewClient(cfg ClientConfig) (*Client, error) {
	id, err := ParseUUID(cfg.UUID)
	if err != nil {
		return nil, err
	}
	if cfg.DialContext == nil {
		return nil, errors.New("nakis: no dialer")
	}
	cfg.Transport = strings.ToLower(strings.TrimSpace(cfg.Transport))
	if cfg.Transport == "" {
		cfg.Transport = "tcp"
	}
	switch cfg.Transport {
	case "tcp", "ws", "nudp":
	default:
		return nil, fmt.Errorf("nakis: transport %q: want tcp, ws or nudp", cfg.Transport)
	}
	cfg.Security = strings.ToLower(strings.TrimSpace(cfg.Security))
	if cfg.Security == "" {
		cfg.Security = "tls"
	}
	switch cfg.Security {
	case "tls":
	case "enc":
		if cfg.Transport != "nudp" {
			return nil, errors.New("nakis: security enc needs transport nudp")
		}
		cfg.TLS = false
	default:
		return nil, fmt.Errorf("nakis: security %q: want tls or enc", cfg.Security)
	}
	if cfg.WSPath == "" {
		cfg.WSPath = "/nakis"
	}
	if cfg.Transport == "nudp" && cfg.Security == "tls" && !cfg.TLS {
		return nil, errors.New("nakis: nudp with security tls needs tls")
	}
	servers := make([]string, 0, len(cfg.Server))
	seen := map[string]bool{}
	for _, item := range cfg.Server {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(item); err != nil {
			return nil, fmt.Errorf("server %q: %w", item, err)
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
	var encClient *enc.Client
	if cfg.Security == "enc" {
		if encClient, err = enc.ClientFor(id); err != nil {
			return nil, err
		}
	}
	var tlsCfg *tls.Config
	if cfg.TLS {
		tlsCfg, err = BuildClientTLS(TLSClientOptions{
			ServerName:  cfg.SNI,
			SkipVerify:  cfg.SkipVerify,
			Pins:        cfg.Pins,
			ALPN:        cfg.ALPN,
			Certificate: cfg.Certificate,
			PrivateKey:  cfg.PrivateKey,
		})
		if err != nil {
			return nil, err
		}
	}
	cfg.RaceCount = clampInt(cfg.RaceCount, 2, 12)
	cfg.PoolLo = clampInt(cfg.PoolLo, 1, 1024)
	cfg.PoolHi = clampInt(cfg.PoolHi, cfg.PoolLo+1, 4096)
	cfg.PoolMaxUses = clampInt(cfg.PoolMaxUses, 0, 100)
	cfg.SendPack = clampInt(cfg.SendPack, 1024, PackCap)
	cfg.SendTail = clampInt(cfg.SendTail, 0, cfg.SendPack-1)
	cfg.SendQuiet = clampInt(cfg.SendQuiet, 0, 64)
	if cfg.PoolMaxAge <= 0 {
		cfg.PoolMaxAge = 45 * time.Second
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 8 * time.Second
	}
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = 10 * time.Second
	}
	if cfg.ShapeWait <= 0 {
		cfg.ShapeWait = 20 * time.Millisecond
	}
	if cfg.HalfCloseTimeout <= 0 {
		cfg.HalfCloseTimeout = 120 * time.Second
	}
	if len(cfg.ShapeUp) > ShapeSlots {
		return nil, fmt.Errorf("shape_up takes at most %d ranges", ShapeSlots)
	}
	for i, r := range cfg.ShapeUp {
		if r[0] < 1 || r[1] < r[0] || r[1] > ShapeCap {
			return nil, fmt.Errorf("shape_up[%d]: need 1 <= min <= max <= %d", i, ShapeCap)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	c := &Client{
		cfg:       cfg,
		id:        id,
		tlsCfg:    tlsCfg,
		transport: cfg.Transport,
		security:  cfg.Security,
		wsPath:    cfg.WSPath,
		wsHost:    cfg.WSHost,
		enc:       encClient,
		pool:     newPurrPool(cfg.PoolHi, cfg.PoolMaxAge, cfg.PoolMaxUses),
		sem:      make(chan struct{}, SpawnCap),
		kick:     make(chan struct{}, 1),
		want:     cfg.PoolLo,
		ctx:      ctx,
		cancel:   cancel,
		active:   map[*Tunnel]struct{}{},
		book:     map[string]*scoreCard{},
		tuneFast: tuning{poolHi: cfg.PoolHi, raceN: 10},
		tuneMid:  tuning{poolHi: cfg.PoolHi, raceN: cfg.RaceCount},
		tuneSlow: tuning{poolHi: minInt(cfg.PoolLo+8, cfg.PoolHi), raceN: 3},
		sess: SessionConfig{
			SendPack:         cfg.SendPack,
			SendTail:         cfg.SendTail,
			SendQuiet:        cfg.SendQuiet,
			ShapeUp:          cfg.ShapeUp,
			ShapeWait:        cfg.ShapeWait,
			HalfCloseTimeout: cfg.HalfCloseTimeout,
			DrainWindow:      ClientDrain,
		},
	}
	mid := c.tuneMid
	c.tuneNow.Store(&mid)
	if cfg.Transport != "tcp" {
		c.mainMux = newMuxLink(c)
		c.udpMux = c.mainMux
	} else {
		c.udpMux = newMuxLink(c)
	}
	return c, nil
}

func (c *Client) ensure() {
	c.start.Do(func() {
		c.loop.Add(1)
		go func() {
			defer c.loop.Done()
			c.run()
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
	if c.mainMux != nil {
		c.mainMux.close()
	}
	if c.udpMux != nil && c.udpMux != c.mainMux {
		c.udpMux.close()
	}
	done := make(chan struct{})
	go func() {
		c.loop.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
	}
	c.abortSessions()
	c.pool.closeAll()
	return nil
}

func (c *Client) abortSessions() {
	c.smu.Lock()
	c.closing = true
	tuns := make([]*Tunnel, 0, len(c.active))
	for tun := range c.active {
		tuns = append(tuns, tun)
	}
	c.smu.Unlock()
	for _, tun := range tuns {
		_ = tun.Close()
	}
}

func (c *Client) track(tun *Tunnel) bool {
	c.smu.Lock()
	defer c.smu.Unlock()
	if c.closing {
		return false
	}
	c.active[tun] = struct{}{}
	return true
}

func (c *Client) untrack(tun *Tunnel) {
	c.smu.Lock()
	delete(c.active, tun)
	c.smu.Unlock()
}

func (c *Client) replyFailed(target string, err error) {
	var mew *MewError
	if errors.As(err, &mew) {
		log.Warnln("[Nakis] the server wouldn't connect to %s: %v", target, err)
		return
	}
	if !errors.Is(err, io.EOF) && !isClosedErr(err) {
		return
	}
	now := time.Now().UnixNano()
	last := c.hinted.Load()
	if now-last < int64(30*time.Second) || !c.hinted.CompareAndSwap(last, now) {
		return
	}
	log.Warnln("[Nakis] the server hung up on a tunnel without answering. Usually that means a wrong uuid, or clocks more than 30s apart")
}

func (c *Client) release(tun *Tunnel, uses int, ok bool) {
	c.untrack(tun)
	if !ok || c.closed.Load() {
		_ = tun.Close()
		return
	}
	if tun.life.spent(uses, tun.Moved()) {
		_ = tun.Close()
		return
	}
	if c.cfg.PoolMaxUses > 0 && uses >= c.cfg.PoolMaxUses {
		_ = tun.Close()
		return
	}
	c.pool.put(tun, uses)
}

func (c *Client) drainWindow() time.Duration {
	d := ClientDrain
	if rtt := time.Duration(c.avgRTT()) * 2; rtt > d {
		d = minDur(rtt, MaxDrain)
	}
	if d > MaxDrain {
		d = MaxDrain
	}
	return d
}

func (c *Client) DialTCP(ctx context.Context, host string, port uint16) (net.Conn, error) {
	c.ensure()
	if c.cfg.Transport != "tcp" {
		return c.mainMux.open(ctx, mux.KindStream, host, port)
	}
	hello, err := HelloBytes(host, port)
	if err != nil {
		return nil, err
	}
	pc, err := c.lease(ctx)
	if err != nil {
		return nil, err
	}
	first := hello
	if !pc.tun.sealed {
		first = append(MakeProof(c.id, pc.tun.bind), hello...)
		pc.tun.sealed = true
	}
	inner := tlsLike(strconv.Itoa(int(port)))
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))
	if !c.track(pc.tun) {
		_ = pc.tun.Close()
		return nil, net.ErrClosed
	}
	ss := newSession(pc.tun, true, target, first, inner, &c.sess)
	ss.fail = c.replyFailed
	ss.drain = c.drainWindow()
	ss.start()
	return &clientConn{Client: c, session: ss, uses: pc.uses}, nil
}

func (c *Client) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	c.ensure()
	if _, err := c.udpMux.session(ctx); err != nil {
		return nil, err
	}
	return newMuxPacketConn(c, c.udpMux), nil
}

type purrConn struct {
	tun  *Tunnel
	uses int
}

func (c *Client) lease(ctx context.Context) (*purrConn, error) {
	if tun, uses, ok := c.pool.take(); ok {
		c.mu.Lock()
		c.hits++
		c.mu.Unlock()
		return c.fresh(&purrConn{tun: tun, uses: uses + 1}), nil
	}
	c.mu.Lock()
	c.miss++
	c.misses++
	tune := *c.tuneNow.Load()
	c.mu.Unlock()
	tun, err := c.race(ctx, tune.raceN)
	if err != nil {
		return nil, err
	}
	return c.fresh(&purrConn{tun: tun, uses: 1}), nil
}

func (c *Client) fresh(pc *purrConn) *purrConn {
	if !pc.tun.life.drawn() {
		pc.tun.life = newLife(c.cfg.PoolMaxUses)
	}
	return pc
}

func (c *Client) run() {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	last := time.Now()
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-c.kick:
		case <-ticker.C:
		}
		if time.Since(last) >= time.Second {
			c.tick()
			last = time.Now()
		}
		c.topUp()
	}
}

func (c *Client) spawn() {
	select {
	case c.sem <- struct{}{}:
	case <-c.ctx.Done():
		c.mu.Lock()
		c.flying--
		c.mu.Unlock()
		return
	}
	defer func() { <-c.sem }()

	pause := time.NewTimer(time.Duration(randInt63n(int64(120 * time.Millisecond))))
	select {
	case <-pause.C:
	case <-c.ctx.Done():
		pause.Stop()
	}
	tun, err := c.dialOne(c.ctx)

	c.mu.Lock()
	c.flying--
	was := c.fails
	if err != nil {
		c.fails++
		c.hold = time.Now().Add(500 * time.Millisecond << uint(minInt(c.fails, 6)))
	} else {
		c.fails = 0
	}
	fails := c.fails
	c.mu.Unlock()
	if err != nil {
		if c.ctx.Err() == nil && (fails == 1 || fails%10 == 0) {
			log.Warnln("[Nakis] couldn't open a tunnel to the server (%d failed in a row), will keep retrying with a growing pause: %v", fails, err)
		}
		return
	}
	if was >= 3 {
		log.Infoln("[Nakis] tunnels to the server are working again")
	}
	c.pool.put(tun, 0)
}

func (c *Client) topUp() {
	if c.cfg.noWarm {
		return
	}
	c.mu.Lock()
	if time.Now().Before(c.hold) {
		c.mu.Unlock()
		return
	}
	idle := c.pool.size()
	n := minInt(minInt(c.want, c.pool.maxSize)-idle-c.flying, SpawnCap-c.flying)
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

func (c *Client) tick() {
	c.mu.Lock()
	need := c.used + 1
	c.used = 0
	if c.miss > 0 {
		c.want += maxInt(c.miss*4, 4)
		c.calm = 0
	} else if need > c.want {
		c.want = need + need/2
		c.calm = 0
	} else {
		c.calm++
		if c.calm >= 10 && c.want > c.cfg.PoolLo && c.want > need*2 {
			c.want = maxInt(c.want-c.want/8, c.cfg.PoolLo)
			c.calm = 0
		}
	}
	hi := c.tuneNow.Load().poolHi
	c.want = minInt(maxInt(c.want, c.cfg.PoolLo), minInt(hi, c.pool.maxSize))
	c.miss = 0
	c.mu.Unlock()

	c.pool.sweep()
	c.retune()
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
	next := tuning{
		poolHi: approach(cur.poolHi, goal.poolHi),
		raceN:  approach(cur.raceN, goal.raceN),
	}
	next.poolHi = minInt(maxInt(next.poolHi, minInt(c.cfg.PoolLo+4, c.cfg.PoolHi)), c.cfg.PoolHi)
	next.raceN = clampInt(next.raceN, 2, 12)
	c.tuneNow.Store(&next)
}

type scoreCard struct {
	lat       int64
	fails     int
	coolUntil time.Time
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
		card.fails = minInt(card.fails+1, 10)
		card.coolUntil = time.Now().Add(minDur(time.Duration(card.fails)*2*time.Second, time.Minute))
		card.lat = minInt64(card.lat*2+int64(time.Second), int64(30*time.Second))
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

func minInt64(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}

func (c *Client) avgRTT() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.rtt
}

func (c *Client) candidates() []string {
	addrs := append([]string(nil), c.cfg.Server...)
	mrandShuffle(addrs)
	c.mu.Lock()
	costs := make(map[string]int64, len(addrs))
	now := time.Now()
	for _, a := range addrs {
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
	sort.SliceStable(addrs, func(i, j int) bool { return costs[addrs[i]] < costs[addrs[j]] })
	return addrs
}

func mrandShuffle(list []string) {
	for i := len(list) - 1; i > 0; i-- {
		j := randIntN(i + 1)
		list[i], list[j] = list[j], list[i]
	}
}

func (c *Client) tlsForDial(ctx context.Context) (*tls.Config, error) {
	cfg := c.tlsCfg
	if c.cfg.ECH == nil {
		return cfg, nil
	}
	list, err := c.cfg.ECH(ctx)
	if err != nil {
		return nil, fmt.Errorf("resolve ECH config: %w", err)
	}
	cfg = cfg.Clone()
	cfg.EncryptedClientHelloConfigList = list
	if cfg.MinVersion < tls.VersionTLS13 {
		cfg.MinVersion = tls.VersionTLS13
	}
	return cfg, nil
}

func (c *Client) dialTo(ctx context.Context, addr string) (*Tunnel, error) {
	start := time.Now()
	dctx, dcancel := context.WithTimeout(ctx, c.cfg.DialTimeout)
	raw, err := c.cfg.DialContext(dctx, "tcp", addr)
	dcancel()
	if err != nil {
		if ctx.Err() == nil {
			c.grade(addr, 0, false)
		}
		return nil, err
	}
	_ = raw.SetDeadline(time.Now().Add(c.cfg.HandshakeTimeout))
	if c.security == "enc" {
		if _, err := raw.Write([]byte("NENC")); err != nil {
			_ = raw.Close()
			return nil, err
		}
		sc, err := c.enc.Handshake(raw)
		_ = raw.SetDeadline(time.Time{})
		if err != nil {
			_ = raw.Close()
			if ctx.Err() == nil {
				c.grade(addr, 0, false)
			}
			return nil, err
		}
		c.grade(addr, time.Since(start), true)
		return WrapTunnel(sc, nil), nil
	}
	var bind []byte
	var batch *Batcher
	conn := raw
	if c.cfg.TLS {
		cfg, err := c.tlsForDial(ctx)
		if err != nil {
			_ = raw.Close()
			return nil, err
		}
		batch = NewBatcher(raw)
		tc := tls.Client(batch, cfg)
		hctx, cancel := context.WithTimeout(ctx, c.cfg.HandshakeTimeout)
		err = tc.HandshakeContext(hctx)
		cancel()
		if err != nil {
			_ = raw.Close()
			if ctx.Err() == nil {
				c.grade(addr, 0, false)
			}
			return nil, fmt.Errorf("tls: %w", err)
		}
		bind, err = bindOf(tc.ConnectionState())
		if err != nil {
			_ = raw.Close()
			return nil, err
		}
		conn = tc
	}
	_ = raw.SetDeadline(time.Time{})
	if c.transport == "ws" {
		wc, err := ws.Dial(conn, c.wsHost, c.wsPath)
		if err != nil {
			_ = raw.Close()
			if ctx.Err() == nil {
				c.grade(addr, 0, false)
			}
			return nil, err
		}
		tun := WrapTunnel(wc, nil)
		tun.bind = bind
		c.grade(addr, time.Since(start), true)
		return tun, nil
	}
	tun := WrapTunnel(conn, batch)
	tun.bind = bind
	c.grade(addr, time.Since(start), true)
	return tun, nil
}
func (c *Client) dialOne(ctx context.Context) (*Tunnel, error) {
	addrs := c.candidates()
	last := errors.New("all dials failed")
	for _, addr := range addrs {
		tun, err := c.dialTo(ctx, addr)
		if err == nil {
			return tun, nil
		}
		last = err
	}
	return nil, last
}

type raceResult struct {
	tun *Tunnel
	err error
}

func (c *Client) race(ctx context.Context, width int) (*Tunnel, error) {
	addrs := c.candidates()
	if len(addrs) > width {
		addrs = addrs[:width]
	}
	if len(addrs) == 0 {
		return nil, errors.New("no server address")
	}

	raceCtx, cancel := context.WithCancel(ctx)
	results := make(chan raceResult, len(addrs))
	for i, addr := range addrs {
		go func(i int, addr string) {
			res := raceResult{err: errSkipped}
			defer func() {
				if r := recover(); r != nil {
					res = raceResult{err: fmt.Errorf("dial panic: %v", r)}
				}
				results <- res
			}()
			if i >= 2 {
				t := time.NewTimer(time.Duration(i-1) * RaceStep)
				defer t.Stop()
				select {
				case <-t.C:
				case <-raceCtx.Done():
					return
				}
			}
			tun, err := c.dialTo(raceCtx, addr)
			res = raceResult{tun: tun, err: err}
		}(i, addr)
	}

	var lastErr error
	for i := range addrs {
		r := <-results
		if r.err == nil {
			go c.adoptLosers(results, len(addrs)-i-1, cancel)
			return r.tun, nil
		}
		if !errors.Is(r.err, errSkipped) {
			lastErr = r.err
		}
	}
	cancel()
	if lastErr == nil {
		lastErr = errors.New("all dials skipped")
	}
	return nil, lastErr
}

func (c *Client) adoptLosers(results <-chan raceResult, left int, cancel context.CancelFunc) {
	for ; left > 0; left-- {
		r := <-results
		if r.err != nil || r.tun == nil {
			continue
		}
		c.pool.put(r.tun, 0)
	}
	cancel()
}
