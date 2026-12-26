package nmux

import (
	"bufio"
	"encoding/binary"
	"io"
	mrand "math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/transport/nakis/internal/scheduler"
)

const (
	initialWindow     = 1 << 20
	maxWindow         = 32 << 20
	batchSize         = 64 << 10
	dgramQueue        = 64 << 10
	maxUrgent         = 1 << 20
	acceptBacklog     = 256
	dgramBacklog      = 128
	safeInitialCredit = 16 << 10
	maxStreamWindow   = 1 << 30
	tickMin           = 10 * time.Second
	probeAfter        = 10 * time.Second
	silentPing        = 2 * time.Minute
	pongTimeout       = 30 * time.Second
	retireAfter       = time.Minute
	writeTimeout      = 30 * time.Second
)

type Tune struct {
	Pacer            scheduler.Tune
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

type queue struct {
	head *Wisp
	tail *Wisp
}

func (q *queue) push(st *Wisp) {
	st.next = nil
	if q.tail == nil {
		q.head = st
	} else {
		q.tail.next = st
	}
	q.tail = st
}

func (q *queue) pop() *Wisp {
	st := q.head
	if st == nil {
		return nil
	}
	q.head = st.next
	if q.head == nil {
		q.tail = nil
	}
	st.next = nil
	return st
}

type Den struct {
	conn   io.ReadWriteCloser
	client bool

	mu      sync.Mutex
	streams map[uint32]*Wisp
	nextID  uint32
	err     error
	done    chan struct{}
	accepts chan *Wisp
	retired bool
	empty   int64

	wmu    sync.Mutex
	urgent []byte
	fast   queue
	small  queue
	normal queue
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
	retireAfter   time.Duration
	halfClose     time.Duration
	initialWindow int
	maxWindow     int
	windowHint    atomic.Int64
	writeTimeout  time.Duration
	budget        func(int64) bool
	draining      atomic.Bool
}

func ClientWith(conn io.ReadWriteCloser, o Tune) *Den {
	return newDen(conn, true, o)
}

func ServerWith(conn io.ReadWriteCloser, o Tune) *Den {
	return newDen(conn, false, o)
}

func newDen(conn io.ReadWriteCloser, client bool, o Tune) *Den {
	s := &Den{
		conn:          conn,
		client:        client,
		retireAfter:   retireAfter,
		streams:       make(map[uint32]*Wisp),
		nextID:        1,
		done:          make(chan struct{}),
		wake:          make(chan struct{}, 1),
		agg:           pacerFor(o),
		tickMin:       defaultDur(o.TickMin, tickMin),
		probeAfter:    defaultDur(o.ProbeAfter, probeAfter),
		silentPing:    defaultDur(o.SilentPing, silentPing),
		pongTimeout:   defaultDur(o.PongTimeout, pongTimeout),
		halfClose:     defaultDur(o.HalfCloseTimeout, 2*time.Minute),
		initialWindow: max(safeInitialCredit, min(defaultInt(o.InitialWindow, initialWindow), maxStreamWindow)),
		writeTimeout:  defaultDur(o.WriteTimeout, writeTimeout),
		budget:        o.Budget,
	}
	s.maxWindow = max(s.initialWindow, min(defaultInt(o.MaxWindow, maxWindow), maxStreamWindow))
	s.windowHint.Store(int64(s.initialWindow))
	if !client {
		s.nextID = 2
		s.accepts = make(chan *Wisp, acceptBacklog)
	}
	s.empty = nanotime()
	s.lastRecv.Store(s.empty)
	go s.readLoop()
	go s.writeLoop()
	go s.keepalive()
	return s
}

func (s *Den) Open(kind byte, addr []byte) (*Wisp, error) {
	if !kindOK(kind, addr) {
		return nil, errKind
	}
	now := nanotime()
	s.mu.Lock()
	if s.err != nil {
		err := s.err
		s.mu.Unlock()
		return nil, err
	}
	if s.retire(now) || s.draining.Load() {
		end := len(s.streams) == 0
		s.mu.Unlock()
		if end {
			s.end()
		}
		return nil, ErrClosed
	}
	id := s.nextID
	s.nextID += 2
	st := newWisp(s, id, kind, append([]byte(nil), addr...))
	s.streams[id] = st
	s.mu.Unlock()
	if err := s.control(frameOpen, id, []byte{kind}, addr); err != nil {
		st.abort()
		return nil, err
	}
	if kind == KindFlow {
		if err := st.announceWindow(); err != nil {
			st.abort()
			return nil, err
		}
	}
	return st, nil
}

func (s *Den) Accept() (*Wisp, error) {
	select {
	case st := <-s.accepts:
		return st, nil
	case <-s.done:
		return nil, s.err
	}
}

func (s *Den) NumStreams() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.streams)
}

func (s *Den) Done() <-chan struct{} { return s.done }

func (s *Den) Close() error {
	s.fail(ErrClosed)
	return nil
}

func (s *Den) fail(err error) {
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

func (s *Den) Err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

func (s *Den) remove(id uint32) {
	s.mu.Lock()
	if _, ok := s.streams[id]; ok {
		delete(s.streams, id)
		if len(s.streams) == 0 {
			s.empty = nanotime()
		}
	}
	end := s.retired && len(s.streams) == 0
	s.mu.Unlock()
	if end {
		s.end()
	}
}

func (s *Den) retire(now int64) bool {
	if !s.client || s.retired || s.retireAfter <= 0 {
		return s.retired
	}
	if now-s.lastRecv.Load() > int64(s.retireAfter) || (len(s.streams) == 0 && now-s.empty > int64(s.retireAfter)) {
		s.retired = true
	}
	return s.retired
}

func (s *Den) end() {
	now := nanotime()
	if s.closing.CompareAndSwap(0, now) {
		seq := s.sendPing(now)
		s.closingSeq.Store(seq)
	}
}

func (s *Den) control(typ byte, id uint32, a, b []byte) error {
	s.mu.Lock()
	if s.err != nil {
		err := s.err
		s.mu.Unlock()
		return err
	}
	s.wmu.Lock()
	s.urgent = appendFrame(s.urgent, typ, id, a, b)
	abusive := len(s.urgent) > maxUrgent
	s.wmu.Unlock()
	s.mu.Unlock()
	notify(s.wake)
	if abusive {
		s.fail(errProtocol)
		return errProtocol
	}
	return nil
}

func (s *Den) puffIt(id uint32, p []byte) error {
	if len(p) == 0 || len(p) > maxPayload {
		return errProtocol
	}
	s.mu.Lock()
	if s.err != nil {
		err := s.err
		s.mu.Unlock()
		return err
	}
	s.wmu.Lock()
	if len(s.urgent) < dgramQueue {
		s.urgent = appendFrame(s.urgent, frameDgram, id, p, nil)
	}
	s.wmu.Unlock()
	s.mu.Unlock()
	notify(s.wake)
	return nil
}

func (s *Den) schedule(st *Wisp) {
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

func (s *Den) push(st *Wisp) {
	if st.queueSmall {
		s.small.push(st)
		return
	}
	s.normal.push(st)
}

func (s *Den) popQ(small bool) *Wisp {
	var st *Wisp
	if small {
		st = s.small.pop()
	} else {
		st = s.normal.pop()
	}
	if st != nil {
		st.queued, st.queueSmall = false, false
	}
	return st
}

func appendFrame(b []byte, typ byte, id uint32, p, q []byte) []byte {
	b = append(b, typ)
	b = binary.BigEndian.AppendUint32(b, id)
	b = binary.BigEndian.AppendUint16(b, uint16(len(p)+len(q)))
	return append(append(b, p...), q...)
}

func (s *Den) report(smp scheduler.Whiff) {
	s.agg.Report(smp)
	if w := s.agg.Window(); w > 0 {
		s.windowHint.Store(int64(w))
	}
}

func (s *Den) scan() (queued, streams, small int) {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	for st := s.normal.head; st != nil; st = st.next {
		st.mu.Lock()
		queued += len(st.out)
		st.mu.Unlock()
		streams++
	}
	for st := s.small.head; st != nil; st = st.next {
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

func (s *Den) writeChunk(p []byte) error {
	if len(p) == 0 {
		return nil
	}
	if c, ok := s.conn.(net.Conn); ok && s.writeTimeout > 0 {
		timeout := s.writeTimeout
		if rtt := time.Duration(s.rtt.Load()); rtt > 0 {
			timeout = max(timeout, 2*rtt)
		}
		timeout = min(timeout, 2*time.Minute)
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

func (s *Den) writeChunks(buf []byte) (int, error) {
	off := 0
	for _, n := range s.agg.Chunks(len(buf)) {
		n = min(n, len(buf)-off)
		if n <= 0 {
			continue
		}
		if err := s.writeChunk(buf[off : off+n]); err != nil {
			return off, err
		}
		off += n
	}
	return off, nil
}

func (s *Den) drainUrgent() []byte {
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

func (s *Den) writeLoop() {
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
			fast := s.fast.head != nil
			s.wmu.Unlock()
			queued, streams, small := s.scan()
			if urgent == 0 && !fast && queued == 0 {
				break
			}
			if fast {
				if urgent > 0 {
					buf = s.drainUrgent()
				} else {
					buf = s.batchFast(buf[:0])
				}
				if len(buf) == 0 {
					continue
				}
				if _, err := s.writeChunks(buf); err != nil {
					s.fail(err)
					return
				}
				continue
			}
			rtt := time.Duration(s.rtt.Load())
			plan := s.agg.Idea(scheduler.Ask{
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
			hasFast := s.fast.head != nil
			s.wmu.Unlock()
			if hasFast {
				continue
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
			written, err := s.writeChunks(buf)
			if err != nil {
				s.report(scheduler.Whiff{Bytes: written, Queued: queued, Urgent: urgent, Streams: streams, Small: small, Frames: frames, Took: time.Since(t0), RTT: rtt, At: time.Now(), Success: false})
				s.fail(err)
				return
			}
			s.report(scheduler.Whiff{Bytes: len(buf), Queued: queued, Urgent: urgent, Streams: streams, Small: small, Frames: frames, Took: time.Since(t0), RTT: rtt, At: time.Now(), Success: true})
			if len(buf) == 0 {
				break
			}
		}
		if cap(buf) > 4<<16 {
			buf = nil
		}
	}
}

func (s *Den) batchFast(b []byte) []byte {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	for {
		st := s.fast.pop()
		if st == nil {
			return b
		}
		st.queued, st.queueSmall = false, false
		var more bool
		b, more = st.take(b, maxPayload)
		if more {
			st.queueSmall = false
			st.queued = true
			s.fast.push(st)
		}
		if len(b) > 0 {
			return b
		}
	}
}

func (s *Den) batch(b []byte, limit, frame int) []byte {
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
		var st *Wisp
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

func (s *Den) readLoop() {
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

func (s *Den) handle(typ byte, id uint32, p []byte) error {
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
		if s.accepts == nil || id == 0 || id&1 == s.nextID&1 || len(p) == 0 || !kindOK(p[0], p[1:]) {
			return errProtocol
		}
		s.mu.Lock()
		if s.err != nil {
			err := s.err
			s.mu.Unlock()
			return err
		}
		if s.streams[id] != nil {
			s.mu.Unlock()
			return errProtocol
		}
		st := newWisp(s, id, p[0], append([]byte(nil), p[1:]...))
		s.streams[id] = st
		s.mu.Unlock()
		if st.kind == KindFlow {
			if err := st.announceWindow(); err != nil {
				st.abort()
				return err
			}
		}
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
		if st.kind != KindFlow {
			return errProtocol
		}
		if err := st.receive(p); err != nil {
			st.refuse()
		}
	case frameFin:
		if st.kind != KindFlow {
			return errProtocol
		}
		st.receiveFin()
	case frameReset:
		st.abort()
	case frameWindow:
		if st.kind != KindFlow || len(p) != 4 {
			return errProtocol
		}
		inc := binary.BigEndian.Uint32(p)
		if inc == 0 || inc > 1<<30 {
			return errProtocol
		}
		if !st.addCredit(int(inc)) {
			st.refuse()
		}
	case frameDgram:
		if st.kind != KindPuff {
			return errProtocol
		}
		st.receiveDgram(p)
	}
	return nil
}

func kindOK(kind byte, addr []byte) bool {
	switch kind {
	case KindFlow:
		return len(addr) > 0
	case KindPuff:
		return len(addr) == 0
	default:
		return false
	}
}

func (s *Den) sampleRTT(d time.Duration) {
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

func (s *Den) keepalive() {
	for {
		select {
		case <-time.After(s.tickMin + mrand.N(s.tickMin)):
		case <-s.done:
			return
		}
		s.check(nanotime())
	}
}

func (s *Den) check(now int64) {
	recv, pinged := s.lastRecv.Load(), s.pinged.Load()
	if pinged > recv && now-pinged > int64(s.pongTimeout) && s.lastRecv.Load() == recv {
		s.report(scheduler.Whiff{RTT: time.Duration(s.rtt.Load()), Streams: s.NumStreams(), At: time.Now(), Success: false})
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

func (s *Den) probe() {
	now := nanotime()
	if s.pinged.Load() == 0 || now-s.lastRecv.Load() > int64(s.probeAfter) {
		s.ping(now)
	}
}

func (s *Den) ping(now int64) {
	if s.pinged.Load() <= s.lastRecv.Load() {
		s.sendPing(now)
	}
}

func (s *Den) sendPing(now int64) uint64 {
	s.pingMu.Lock()
	if s.pings == nil {
		s.pings = make(map[uint64]int64)
	}
	seq := s.pingSeq.Add(1)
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

func (s *Den) addr(remote bool) net.Addr {
	c, ok := s.conn.(net.Conn)
	if !ok {
		return nil
	}
	if remote {
		return c.RemoteAddr()
	}
	return c.LocalAddr()
}

var _ net.Conn = (*Wisp)(nil)

func (s *Den) RTT() time.Duration { return time.Duration(s.rtt.Load()) }

func (s *Den) Idle() time.Duration { return time.Duration(nanotime() - s.lastRecv.Load()) }

func (s *Den) PingNow() { s.ping(nanotime()) }

type Glance struct {
	Streams int
	RTT     time.Duration
	Idle    time.Duration
	Pacer   scheduler.Tally
}

func (s *Den) Glance() Glance {
	s.mu.Lock()
	n := len(s.streams)
	s.mu.Unlock()
	return Glance{Streams: n, RTT: s.RTT(), Idle: s.Idle(), Pacer: s.agg.Tally()}
}

func pacerFor(o Tune) *scheduler.Pacer {
	if o.Pacer.FloorBatch == 0 && o.Pacer.CeilBatch == 0 {
		return scheduler.Wake()
	}
	return scheduler.WakeWith(o.Pacer)
}

func defaultDur(v, d time.Duration) time.Duration {
	if v <= 0 {
		return d
	}
	return v
}

func (s *Den) Draining() bool { return s.draining.Load() }

func (s *Den) GoAway() {
	s.draining.Store(true)
	s.control(frameGoAway, 0, nil, nil)
}

func defaultInt(v, d int) int {
	if v <= 0 {
		return d
	}
	return v
}
