package nmux

import (
	"bufio"
	"encoding/binary"
	"github.com/metacubex/mihomo/transport/nakis/internal/scheduler"
	"io"
	mrand "math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	initialWindow = 1 << 20
	maxWindow     = 32 << 20
	batchSize     = 64 << 10
	dgramQueue    = 64 << 10
	maxUrgent     = 1 << 20
	acceptBacklog = 256
	dgramBacklog  = 128
	tickMin       = 10 * time.Second
	probeAfter    = 10 * time.Second
	silentPing    = 2 * time.Minute
	pongTimeout   = 30 * time.Second
	retireAfter   = time.Minute
	writeTimeout  = 30 * time.Second
)

type Options struct {
	Pacer            scheduler.Options
	Budget           func(delta int64) bool
	WriteTimeout     time.Duration
	TickMin          time.Duration
	ProbeAfter       time.Duration
	SilentPing       time.Duration
	PongTimeout      time.Duration
	HalfCloseTimeout time.Duration
	InitialWindow    int
	MaxWindow        int
}

type Session struct {
	conn   io.ReadWriteCloser
	client bool

	mu      sync.Mutex
	streams map[uint32]*Stream
	nextID  uint32
	err     error
	done    chan struct{}
	accepts chan *Stream
	retired bool
	empty   int64

	wmu    sync.Mutex
	urgent []byte
	head   *Stream
	tail   *Stream
	shead  *Stream
	stail  *Stream
	wake   chan struct{}

	rtt           atomic.Int64
	lastRecv      atomic.Int64
	pinged        atomic.Int64
	busy          atomic.Bool
	closing       atomic.Int64
	closingSeq    atomic.Uint64
	pingSeq       atomic.Uint64
	pingMu        sync.Mutex
	pings         map[uint64]int64
	agg           *scheduler.Pacer
	tickMin       time.Duration
	probeAfter    time.Duration
	silentPing    time.Duration
	pongTimeout   time.Duration
	halfClose     time.Duration
	initialWindow int
	maxWindow     int
	windowHint    atomic.Int64
	writeTimeout  time.Duration
	budget        func(int64) bool
	draining      atomic.Bool
}

func Client(conn io.ReadWriteCloser) *Session { return newSession(conn, true, false, Options{}) }
func ClientWith(conn io.ReadWriteCloser, o Options) *Session {
	return newSession(conn, true, false, o)
}
func ServerWith(conn io.ReadWriteCloser, o Options) *Session {
	return newSession(conn, false, true, o)
}
func ClientAcceptingWith(conn io.ReadWriteCloser, o Options) *Session {
	return newSession(conn, true, true, o)
}

func Server(conn io.ReadWriteCloser) *Session { return newSession(conn, false, true, Options{}) }
func ClientAccepting(conn io.ReadWriteCloser) *Session {
	return newSession(conn, true, true, Options{})
}

func newSession(conn io.ReadWriteCloser, client, accept bool, o Options) *Session {
	s := &Session{
		conn:          conn,
		client:        client,
		streams:       make(map[uint32]*Stream),
		nextID:        1,
		done:          make(chan struct{}),
		wake:          make(chan struct{}, 1),
		agg:           pacerFor(o),
		tickMin:       defaultDur(o.TickMin, tickMin),
		probeAfter:    defaultDur(o.ProbeAfter, probeAfter),
		silentPing:    defaultDur(o.SilentPing, silentPing),
		pongTimeout:   defaultDur(o.PongTimeout, pongTimeout),
		halfClose:     defaultDur(o.HalfCloseTimeout, 2*time.Minute),
		initialWindow: defaultInt(o.InitialWindow, initialWindow),
		maxWindow:     defaultInt(o.MaxWindow, maxWindow),
		writeTimeout:  defaultDur(o.WriteTimeout, writeTimeout),
		budget:        o.Budget,
	}
	s.windowHint.Store(int64(s.initialWindow))
	if s.maxWindow < s.initialWindow {
		s.maxWindow = s.initialWindow
	}
	if !client {
		s.nextID = 2
	}
	if accept {
		s.accepts = make(chan *Stream, acceptBacklog)
	}
	s.empty = nanotime()
	s.lastRecv.Store(s.empty)
	go s.readLoop()
	go s.writeLoop()
	go s.keepalive()
	return s
}

func (s *Session) Open(kind byte, addr []byte) (*Stream, error) {
	now := nanotime()
	s.mu.Lock()
	if s.err != nil || s.retire(now) || s.draining.Load() {
		err, end := s.err, s.err == nil && len(s.streams) == 0
		s.mu.Unlock()
		if end {
			s.end()
		}
		if err == nil {
			err = ErrClosed
		}
		return nil, err
	}
	id := s.nextID
	s.nextID += 2
	st := newStream(s, id, kind, nil)
	s.streams[id] = st
	s.mu.Unlock()
	s.control(frameOpen, id, []byte{kind}, addr)
	return st, nil
}

func (s *Session) Accept() (*Stream, error) {
	select {
	case st := <-s.accepts:
		return st, nil
	case <-s.done:
		return nil, s.err
	}
}

func (s *Session) NumStreams() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.streams)
}

func (s *Session) Done() <-chan struct{} { return s.done }

func (s *Session) Close() error {
	s.fail(ErrClosed)
	return nil
}

func (s *Session) fail(err error) {
	s.mu.Lock()
	if s.err != nil {
		s.mu.Unlock()
		return
	}
	s.err = err
	close(s.done)
	s.mu.Unlock()
	s.conn.Close()
}

func (s *Session) Err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

func (s *Session) remove(id uint32) {
	s.mu.Lock()
	delete(s.streams, id)
	if len(s.streams) == 0 {
		s.empty = nanotime()
	}
	end := s.retired && len(s.streams) == 0
	s.mu.Unlock()
	if end {
		s.end()
	}
}

func (s *Session) retire(now int64) bool {
	if s.client && !s.retired && (now-s.lastRecv.Load() > int64(retireAfter) ||
		len(s.streams) == 0 && now-s.empty > int64(retireAfter)) {
		s.retired = true
	}
	return s.retired
}

func (s *Session) end() {
	now := nanotime()
	if s.closing.CompareAndSwap(0, now) {
		seq := s.sendPing(now)
		s.closingSeq.Store(seq)
	}
}

func (s *Session) control(typ byte, id uint32, a, b []byte) {
	s.wmu.Lock()
	s.urgent = appendFrame(s.urgent, typ, id, a, b)
	abusive := len(s.urgent) > maxUrgent
	s.wmu.Unlock()
	if abusive {
		s.fail(errProtocol)
	}
	notify(s.wake)
}

func (s *Session) datagram(id uint32, p []byte) {
	s.wmu.Lock()
	if len(s.urgent) < dgramQueue {
		s.urgent = appendFrame(s.urgent, frameDgram, id, p, nil)
	}
	s.wmu.Unlock()
	notify(s.wake)
}

func (s *Session) schedule(st *Stream) {
	s.wmu.Lock()
	if !st.queued {
		st.mu.Lock()
		small := st.credit > 0 && len(st.out) > 0 && len(st.out) <= 2048
		st.mu.Unlock()
		st.queueSmall = small
		st.queued = true
		s.push(st)
	}
	s.wmu.Unlock()
	notify(s.wake)
}

func (s *Session) push(st *Stream) {
	if st.queueSmall {
		if s.stail == nil {
			s.shead = st
		} else {
			s.stail.next = st
		}
		s.stail = st
		return
	}
	if s.tail == nil {
		s.head = st
	} else {
		s.tail.next = st
	}
	s.tail = st
}

func (s *Session) popQ(small bool) *Stream {
	if small {
		st := s.shead
		if st == nil {
			return nil
		}
		s.shead = st.next
		if s.shead == nil {
			s.stail = nil
		}
		st.next = nil
		st.queued, st.queueSmall = false, false
		return st
	}
	st := s.head
	if st == nil {
		return nil
	}
	s.head = st.next
	if s.head == nil {
		s.tail = nil
	}
	st.next = nil
	st.queued, st.queueSmall = false, false
	return st
}

func appendFrame(b []byte, typ byte, id uint32, p, q []byte) []byte {
	b = append(b, typ)
	b = binary.BigEndian.AppendUint32(b, id)
	b = binary.BigEndian.AppendUint16(b, uint16(len(p)+len(q)))
	return append(append(b, p...), q...)
}

func (s *Session) report(smp scheduler.Sample) {
	s.agg.Report(smp)
	if w := s.agg.Window(); w > 0 {
		s.windowHint.Store(int64(w))
	}
}

func (s *Session) scan() (queued, streams, small int) {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	for st := s.head; st != nil; st = st.next {
		st.mu.Lock()
		queued += len(st.out)
		st.mu.Unlock()
		streams++
	}
	for st := s.shead; st != nil; st = st.next {
		st.mu.Lock()
		queued += len(st.out)
		st.mu.Unlock()
		streams++
		small++
	}
	return queued, streams, small
}

func countFrames(b []byte) int {
	n := 0
	for pos := 0; pos+headerSize <= len(b); {
		ln := int(binary.BigEndian.Uint16(b[pos+5 : pos+7]))
		pos += headerSize + ln
		if pos > len(b) {
			break
		}
		n++
	}
	return n
}

func frameEnds(b []byte) []int {
	var out []int
	for pos := 0; pos+headerSize <= len(b); {
		ln := int(binary.BigEndian.Uint16(b[pos+5 : pos+7]))
		pos += headerSize + ln
		if pos > len(b) {
			break
		}
		out = append(out, pos)
	}
	return out
}

func (s *Session) writeChunk(p []byte) error {
	if len(p) == 0 {
		return nil
	}
	if c, ok := s.conn.(net.Conn); ok && s.writeTimeout > 0 {
		timeout := s.writeTimeout
		if rtt := time.Duration(s.rtt.Load()); rtt > 0 {
			d := 2 * rtt
			if d < time.Second {
				d = time.Second
			}
			if d > 5*time.Second {
				d = 5 * time.Second
			}
			if d < timeout {
				timeout = d
			}
		}
		_ = c.SetWriteDeadline(time.Now().Add(timeout))
		defer c.SetWriteDeadline(time.Time{})
	}
	for len(p) > 0 {
		n, err := s.conn.Write(p)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		p = p[n:]
	}
	return nil
}

func (s *Session) drainUrgent() []byte {
	s.wmu.Lock()
	if len(s.urgent) == 0 {
		s.wmu.Unlock()
		return nil
	}
	out := append([]byte(nil), s.urgent...)
	s.urgent = s.urgent[:0]
	s.wmu.Unlock()
	return out
}

func (s *Session) writeLoop() {
	var buf []byte
	for {
		select {
		case <-s.wake:
		case <-s.done:
			return
		}
		s.probe()
		for {
			s.wmu.Lock()
			urgent := len(s.urgent)
			s.wmu.Unlock()
			queued, streams, small := s.scan()
			if urgent == 0 && queued == 0 {
				break
			}
			rtt := time.Duration(s.rtt.Load())
			plan := s.agg.Plan(scheduler.Input{
				Queued: queued, Urgent: urgent, Streams: streams, Small: small, RTT: rtt, Now: time.Now(),
			})
			if !plan.Urgent && plan.Delay > 0 {
				tm := time.NewTimer(plan.Delay)
			wait:
				for {
					select {
					case <-tm.C:
						break wait
					case <-s.done:
						tm.Stop()
						return
					case <-s.wake:
						tm.Stop()
						break wait
					}
				}
			}
			s.wmu.Lock()
			hasUrgent := len(s.urgent) > 0
			s.wmu.Unlock()
			queued, streams, small = s.scan()
			if !hasUrgent && queued == 0 {
				break
			}
			buf = s.batch(buf[:0], plan.Batch, plan.Frame)
			frames := countFrames(buf)
			t0 := time.Now()
			chunks := s.agg.Chunks(len(buf))
			off := 0
			bounds := frameEnds(buf)
			bi := 0
			for _, n := range chunks {
				if n > len(buf)-off {
					n = len(buf) - off
				}
				if n <= 0 {
					continue
				}
				if err := s.writeChunk(buf[off : off+n]); err != nil {
					s.report(scheduler.Sample{Bytes: off, Queued: queued, Urgent: urgent, Streams: streams, Small: small, Frames: frames, Took: time.Since(t0), RTT: rtt, At: time.Now(), Success: false})
					s.fail(err)
					return
				}
				off += n
				for bi < len(bounds) && bounds[bi] < off {
					bi++
				}
				if bi < len(bounds) && bounds[bi] == off {
					if u := s.drainUrgent(); len(u) > 0 {
						if err := s.writeChunk(u); err != nil {
							s.report(scheduler.Sample{Bytes: off, Queued: queued, Urgent: urgent, Streams: streams, Small: small, Frames: frames, Took: time.Since(t0), RTT: rtt, At: time.Now(), Success: false})
							s.fail(err)
							return
						}
					}
				}
			}
			s.report(scheduler.Sample{Bytes: len(buf), Queued: queued, Urgent: urgent, Streams: streams, Small: small, Frames: frames, Took: time.Since(t0), RTT: rtt, At: time.Now(), Success: true})
			if len(buf) == 0 {
				break
			}
		}
		if cap(buf) > 4<<16 {
			buf = nil
		}
	}
}

func (s *Session) batch(b []byte, limit, frame int) []byte {
	if limit <= 0 {
		limit = batchSize
	}
	if frame <= 0 {
		frame = maxPayload
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	b = append(b, s.urgent...)
	s.urgent = s.urgent[:0]
	smallQuota := 4
	for end := len(b) + limit; len(b) < end; {
		var st *Stream
		if smallQuota > 0 {
			st = s.popQ(true)
			if st != nil {
				smallQuota--
			}
		}
		if st == nil {
			st = s.popQ(false)
		}
		if st == nil {
			st = s.popQ(true)
		}
		if st == nil {
			break
		}
		var more bool
		b, more = st.take(b, frame)
		if more {
			st.mu.Lock()
			st.queueSmall = len(st.out) > 0 && len(st.out) <= 2048
			st.mu.Unlock()
			st.queued = true
			s.push(st)
		}
	}
	return b
}

func (s *Session) readLoop() {
	r := bufio.NewReaderSize(s.conn, 2*maxPayload)
	for {
		h, err := r.Peek(headerSize)
		if err != nil {
			s.fail(err)
			return
		}
		typ, id, n := h[0], binary.BigEndian.Uint32(h[1:]), int(binary.BigEndian.Uint16(h[5:]))
		if n > maxPayload {
			s.fail(errProtocol)
			return
		}
		r.Discard(headerSize)
		p, err := r.Peek(n)
		if err != nil {
			s.fail(err)
			return
		}
		s.lastRecv.Store(nanotime())
		if err := s.handle(typ, id, p); err != nil {
			s.fail(err)
			return
		}
		r.Discard(n)
	}
}

func (s *Session) handle(typ byte, id uint32, p []byte) error {
	if typ != framePing && typ != framePong && !s.busy.Load() {
		s.busy.Store(true)
	}
	switch typ {
	case frameGoAway:
		s.draining.Store(true)
		s.mu.Lock()
		s.retired = true
		s.mu.Unlock()
		return nil
	case framePing:
		s.control(framePong, 0, p, nil)
		return nil
	case framePong:
		if len(p) == 16 {
			seq := binary.BigEndian.Uint64(p[:8])
			t := int64(binary.BigEndian.Uint64(p[8:]))
			s.pingMu.Lock()
			sent, ok := s.pings[seq]
			if ok {
				delete(s.pings, seq)
			}
			s.pingMu.Unlock()
			if ok && sent == t {
				d := time.Duration(nanotime() - sent)
				if d > 0 && d < 10*time.Minute {
					s.sampleRTT(d)
				}
				if seq == s.closingSeq.Load() && seq != 0 {
					return ErrClosed
				}
			}
		}
		return nil
	case frameOpen:

		if s.accepts == nil || id&1 == s.nextID&1 || len(p) == 0 {
			return errProtocol
		}
		s.mu.Lock()
		if s.streams[id] != nil {
			s.mu.Unlock()
			return errProtocol
		}
		st := newStream(s, id, p[0], append([]byte(nil), p[1:]...))
		s.streams[id] = st
		s.mu.Unlock()
		select {
		case s.accepts <- st:
		default:
			st.refuse()
		}
		return nil
	}
	if typ >= 0x80 {
		return nil
	}
	if typ > framePong {
		return errProtocol
	}
	s.mu.Lock()
	st := s.streams[id]
	s.mu.Unlock()
	if st == nil {
		return nil
	}
	switch typ {
	case frameData:
		if err := st.receive(p); err != nil {
			st.refuse()
		}
	case frameFin:
		st.receiveFin()
	case frameReset:
		st.abort()
	case frameWindow:
		if len(p) != 4 {
			return errProtocol
		}
		inc := binary.BigEndian.Uint32(p)
		if inc > 1<<30 || !st.addCredit(int(inc)) {
			st.refuse()
		}
	case frameDgram:
		st.receiveDgram(p)
	}
	return nil
}

func (s *Session) sampleRTT(d time.Duration) {
	if d > 10*time.Minute {
		return
	}
	d = max(d, 1)
	if old := s.rtt.Load(); old != 0 {
		d = (7*time.Duration(old) + d) / 8
	}
	s.rtt.Store(int64(d))
}

var epoch = time.Now().Add(-time.Hour)

func nanotime() int64 { return int64(time.Since(epoch)) }

func (s *Session) keepalive() {
	for {
		select {
		case <-time.After(s.tickMin + mrand.N(s.tickMin)):
		case <-s.done:
			return
		}
		s.check(nanotime())
	}
}

func (s *Session) check(now int64) {
	recv, pinged := s.lastRecv.Load(), s.pinged.Load()
	if pinged > recv && now-pinged > int64(s.pongTimeout) && s.lastRecv.Load() == recv {
		s.report(scheduler.Sample{RTT: time.Duration(s.rtt.Load()), Streams: s.NumStreams(), At: time.Now(), Success: false})
		s.fail(errSilent)
		return
	}
	if s.busy.Swap(false) || now-recv > int64(s.silentPing) {
		s.ping(now)
	}
	if s.client {
		s.mu.Lock()
		end := s.err == nil && s.retire(now) && len(s.streams) == 0
		s.mu.Unlock()
		if end {
			s.end()
		}
	}
}

func (s *Session) probe() {
	now := nanotime()
	if s.pinged.Load() == 0 || now-s.lastRecv.Load() > int64(s.probeAfter) {
		s.ping(now)
	}
}

func (s *Session) ping(now int64) {
	if s.pinged.Load() <= s.lastRecv.Load() {
		s.sendPing(now)
	}
}

func (s *Session) sendPing(now int64) uint64 {
	s.pingMu.Lock()
	if s.pings == nil {
		s.pings = make(map[uint64]int64)
	}
	s.pingMu.Unlock()
	seq := s.pingSeq.Add(1)
	s.pingMu.Lock()
	s.pings[seq] = now
	for k, at := range s.pings {
		if now-at > int64(2*time.Minute) {
			delete(s.pings, k)
		}
	}
	s.pingMu.Unlock()
	s.pinged.Store(now)
	var p [16]byte
	binary.BigEndian.PutUint64(p[:8], seq)
	binary.BigEndian.PutUint64(p[8:], uint64(now))
	if s.closing.Load() != 0 && s.closingSeq.Load() == 0 {
		s.closingSeq.Store(seq)
	}
	s.control(framePing, 0, p[:], nil)
	return seq
}

func (s *Session) addr(remote bool) net.Addr {
	c, ok := s.conn.(net.Conn)
	switch {
	case !ok:
		return nil
	case remote:
		return c.RemoteAddr()
	}
	return c.LocalAddr()
}

var _ net.Conn = (*Stream)(nil)

func (s *Session) RTT() time.Duration { return time.Duration(s.rtt.Load()) }

func (s *Session) Idle() time.Duration { return time.Duration(nanotime() - s.lastRecv.Load()) }

func (s *Session) PingNow() { s.sendPing(nanotime()) }

type Info struct {
	Streams int
	RTT     time.Duration
	Idle    time.Duration
	Pacer   scheduler.Stat
}

func (s *Session) Info() Info {
	s.mu.Lock()
	n := len(s.streams)
	s.mu.Unlock()
	return Info{Streams: n, RTT: s.RTT(), Idle: s.Idle(), Pacer: s.agg.Stat()}
}

func pacerFor(o Options) *scheduler.Pacer {
	if o.Pacer.FloorBatch == 0 && o.Pacer.CeilBatch == 0 {
		return scheduler.New()
	}
	return scheduler.NewWith(o.Pacer)
}

func defaultDur(v, d time.Duration) time.Duration {
	if v <= 0 {
		return d
	}
	return v
}

func (s *Session) Draining() bool { return s.draining.Load() }

func (s *Session) GoAway() {
	s.draining.Store(true)
	s.control(frameGoAway, 0, nil, nil)
}

func defaultInt(v, d int) int {
	if v <= 0 {
		return d
	}
	return v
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
