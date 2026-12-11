package mux

import (
	"bufio"
	"encoding/binary"
	"io"
	mrand "math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const maxUrgent = 1 << 20

type Session struct {
	conn   io.ReadWriteCloser
	cfg    Config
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
	wake   chan struct{}

	rtt      atomic.Int64
	lastRecv atomic.Int64
	pinged   atomic.Int64
	busy     atomic.Bool
	closing  atomic.Int64
}

func Client(conn io.ReadWriteCloser, cfg Config) *Session {
	return newSession(conn, true, false, cfg)
}

func Server(conn io.ReadWriteCloser, cfg Config) *Session {
	return newSession(conn, false, true, cfg)
}

func ClientAccepting(conn io.ReadWriteCloser, cfg Config) *Session {
	return newSession(conn, true, true, cfg)
}

func newSession(conn io.ReadWriteCloser, client, accept bool, cfg Config) *Session {
	cfg = cfg.repair()
	s := &Session{
		conn:    conn,
		cfg:     cfg,
		client:  client,
		streams: make(map[uint32]*Stream),
		nextID:  1,
		done:    make(chan struct{}),
		wake:    make(chan struct{}, 1),
	}
	if !client {
		s.nextID = 2
	}
	if accept {
		s.accepts = make(chan *Stream, cfg.AcceptBacklog)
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
	if s.err != nil || s.retire(now) {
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
	if s.client && !s.retired && (now-s.lastRecv.Load() > int64(s.cfg.RetireAfter) ||
		len(s.streams) == 0 && now-s.empty > int64(s.cfg.RetireAfter)) {
		s.retired = true
	}
	return s.retired
}

func (s *Session) end() {
	now := nanotime()
	if s.closing.CompareAndSwap(0, now) {
		s.sendPing(now)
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
	if len(s.urgent) < s.cfg.DgramQueue {
		s.urgent = appendFrame(s.urgent, frameDgram, id, p, nil)
	}
	s.wmu.Unlock()
	notify(s.wake)
}

func (s *Session) schedule(st *Stream) {
	s.wmu.Lock()
	if !st.queued {
		st.queued = true
		s.push(st)
	}
	s.wmu.Unlock()
	notify(s.wake)
}

func (s *Session) push(st *Stream) {
	if s.tail == nil {
		s.head = st
	} else {
		s.tail.next = st
	}
	s.tail = st
}

func (s *Session) pop() *Stream {
	st := s.head
	if s.head = st.next; s.head == nil {
		s.tail = nil
	}
	st.next = nil
	return st
}

func appendFrame(b []byte, typ byte, id uint32, p, q []byte) []byte {
	b = append(b, typ)
	b = binary.BigEndian.AppendUint32(b, id)
	b = binary.BigEndian.AppendUint16(b, uint16(len(p)+len(q)))
	return append(append(b, p...), q...)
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
		for buf = s.batch(buf[:0]); len(buf) > 0; buf = s.batch(buf[:0]) {
			if _, err := s.conn.Write(buf); err != nil {
				s.fail(err)
				return
			}
		}
		if cap(buf) > 4*s.cfg.BatchSize {
			buf = nil
		}
	}
}

func (s *Session) batch(b []byte) []byte {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	b = append(b, s.urgent...)
	s.urgent = s.urgent[:0]
	for end := len(b) + s.cfg.BatchSize; len(b) < end && s.head != nil; {
		st := s.pop()
		var more bool
		b, more = st.take(b)
		if st.queued = more; more {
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
	case framePing:
		s.control(framePong, 0, p, nil)
		return nil
	case framePong:
		if len(p) == 8 {
			t := int64(binary.BigEndian.Uint64(p))
			s.sampleRTT(time.Duration(nanotime() - t))
			if t == s.closing.Load() {
				return ErrClosed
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
		return st.receive(p)
	case frameFin:
		st.receiveFin()
	case frameReset:
		st.abort()
	case frameWindow:
		if len(p) != 4 {
			return errProtocol
		}
		st.addCredit(int(binary.BigEndian.Uint32(p)))
	case frameDgram:
		st.receiveDgram(p)
	}
	return nil
}

func (s *Session) sampleRTT(d time.Duration) {
	d = maxDur(d, 1)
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
		case <-time.After(s.cfg.TickMin + mrand.N(s.cfg.TickMin)):
		case <-s.done:
			return
		}
		s.check(nanotime())
	}
}

func (s *Session) check(now int64) {
	recv, pinged := s.lastRecv.Load(), s.pinged.Load()
	if pinged > recv && now-pinged > int64(s.cfg.PongTimeout) {
		s.fail(errSilent)
		return
	}
	if s.busy.Swap(false) || now-recv > int64(s.cfg.SilentPing) {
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
	if s.pinged.Load() == 0 || now-s.lastRecv.Load() > int64(s.cfg.ProbeAfter) {
		s.ping(now)
	}
}

func (s *Session) ping(now int64) {
	if s.pinged.Load() <= s.lastRecv.Load() {
		s.sendPing(now)
	}
}

func (s *Session) sendPing(now int64) {
	s.pinged.Store(now)
	s.control(framePing, 0, binary.BigEndian.AppendUint64(nil, uint64(now)), nil)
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
