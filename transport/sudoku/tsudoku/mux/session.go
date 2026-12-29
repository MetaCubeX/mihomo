package mux

import (
	"bufio"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	mrand "github.com/metacubex/randv2"
)

const (
	initialWindow = 256 << 10 // per-stream receive window at open
	maxWindow     = 16 << 20  // ceiling for window auto-tuning
	batchSize     = 64 << 10  // bytes the writer gathers per write
	dgramQueue    = 64 << 10  // urgent bytes beyond which datagrams drop
	maxUrgent     = 1 << 20   // urgent bytes beyond which the peer is abusive
	acceptBacklog = 256
	dgramBacklog  = 128
	tickMin       = 10 * time.Second // liveness checks fall at random in [min, 2*min)
	probeAfter    = 10 * time.Second // silence after which a write carries a ping
	silentPing    = 2 * time.Minute  // silence after which a session is pinged anyway
	pongTimeout   = 30 * time.Second // after which a ping heard nothing back: the peer is gone
	retireAfter   = time.Minute      // see Open
)

// Session multiplexes streams over one connection. The client opens
// streams with odd ids. The server opens streams with even ids, and only on
// a session that accepts them (see ClientAccepting), where the client has
// exposed names to it.
//
// One writer goroutine owns the connection's write side. Each write takes
// the urgent frames (control frames and datagrams) first, then data frames
// from the streams that have data and credit, one frame per stream in
// turn. So a bulk stream delays others by at most one batch, and the read
// loop never blocks on a write.
type Session struct {
	conn   io.ReadWriteCloser
	client bool

	mu      sync.Mutex
	streams map[uint32]*Stream
	nextID  uint32
	err     error
	done    chan struct{}
	accepts chan *Stream
	retired bool  // a client session that takes no new streams
	empty   int64 // nanotime since when it has had no streams

	wmu    sync.Mutex
	urgent []byte  // control frames and datagrams, sent first
	head   *Stream // streams with data and credit, served in turn,
	tail   *Stream // linked through Stream.next
	wake   chan struct{}

	rtt      atomic.Int64 // smoothed round-trip time, ns
	lastRecv atomic.Int64 // nanotime of the last frame received
	pinged   atomic.Int64 // nanotime of the last ping, unanswered while after lastRecv
	busy     atomic.Bool  // a frame other than ping and pong came since the last check
	closing  atomic.Int64 // the ping on whose pong a retired session ends
}

func Client(conn io.ReadWriteCloser) *Session { return newSession(conn, true, false) }
func Server(conn io.ReadWriteCloser) *Session { return newSession(conn, false, true) }

// ClientAccepting returns a client session that also accepts the streams
// the server opens.
func ClientAccepting(conn io.ReadWriteCloser) *Session { return newSession(conn, true, true) }

func newSession(conn io.ReadWriteCloser, client, accept bool) *Session {
	s := &Session{
		conn:    conn,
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
		s.accepts = make(chan *Stream, acceptBacklog)
	}
	s.empty = nanotime()
	s.lastRecv.Store(s.empty)
	go s.readLoop()
	go s.writeLoop()
	go s.keepalive()
	return s
}

// Open opens a stream of the given kind to addr. It does not wait for the
// peer: data written right away travels with the open frame.
//
// A session that has had no stream, or heard nothing, for a minute is
// retired: Open fails with ErrClosed, so that new streams go to a new
// session rather than to a connection that may have died unnoticed, and
// the session ends once its streams have.
func (s *Session) Open(kind byte, addr []byte) (*Stream, error) {
	now := nanotime()
	s.mu.Lock()
	if s.err != nil || s.retire(now) {
		err, end := s.err, s.err == nil && len(s.streams) == 0
		s.mu.Unlock()
		if end { // now, while the radio is up anyway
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

// Accept returns the next stream the peer opened.
func (s *Session) Accept() (*Stream, error) {
	select {
	case st := <-s.accepts:
		return st, nil
	case <-s.done:
		return nil, s.err
	}
}

// NumStreams reports how many streams are open.
func (s *Session) NumStreams() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.streams)
}

// Done is closed when the session ends.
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

// Err returns why the session ended, nil while it has not.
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

// retire retires a client session that has had no stream, or heard
// nothing, for retireAfter, and reports whether it is retired; mu is held.
func (s *Session) retire(now int64) bool {
	if s.client && !s.retired && (now-s.lastRecv.Load() > int64(retireAfter) ||
		len(s.streams) == 0 && now-s.empty > int64(retireAfter)) {
		s.retired = true
	}
	return s.retired
}

// end ends a retired session without streams on the pong to a last ping:
// the frames its streams sent as they ended, queued before the ping on an
// ordered connection, have then arrived. Closing at once could lose them.
func (s *Session) end() {
	now := nanotime()
	if s.closing.CompareAndSwap(0, now) {
		s.sendPing(now)
	}
}

// control queues an urgent frame whose payload is a | b. It never blocks,
// so the read loop may call it.
func (s *Session) control(typ byte, id uint32, a, b []byte) {
	s.wmu.Lock()
	s.urgent = appendFrame(s.urgent, typ, id, a, b)
	abusive := len(s.urgent) > maxUrgent
	s.wmu.Unlock()
	if abusive { // the peer makes us answer faster than it reads
		s.fail(errProtocol)
	}
	notify(s.wake)
}

// datagram queues a datagram frame, or drops it, as UDP would, when the
// urgent queue is already long.
func (s *Session) datagram(id uint32, p []byte) {
	s.wmu.Lock()
	if len(s.urgent) < dgramQueue {
		s.urgent = appendFrame(s.urgent, frameDgram, id, p, nil)
	}
	s.wmu.Unlock()
	notify(s.wake)
}

// schedule puts st in line for the writer unless it is already there.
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
		if cap(buf) > 4*batchSize { // a burst of control frames: let it go
			buf = nil
		}
	}
}

// batch appends the next write to b: all urgent frames, then up to
// batchSize bytes of data frames from the ready streams in turn. Data
// always gets its share, however busy the urgent queue is.
func (s *Session) batch(b []byte) []byte {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	b = append(b, s.urgent...)
	s.urgent = s.urgent[:0]
	for end := len(b) + batchSize; len(b) < end && s.head != nil; {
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

// handle processes one frame; p is only valid during the call.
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
		// The peer's ids have the other parity than ours.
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
			st.refuse() // backlog full: refuse rather than stall the session
		}
		return nil
	}
	if typ >= 0x80 {
		return nil // unknown extension
	}
	if typ > framePong {
		return errProtocol
	}
	s.mu.Lock()
	st := s.streams[id]
	s.mu.Unlock()
	if st == nil {
		return nil // frames racing a close or reset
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

// sampleRTT takes a round trip into rtt. One shorter than the clock's tick,
// as on Windows, still counts: an rtt of 0 means none was timed yet.
func (s *Session) sampleRTT(d time.Duration) {
	d = max(d, 1)
	if old := s.rtt.Load(); old != 0 {
		d = (7*time.Duration(old) + d) / 8
	}
	s.rtt.Store(int64(d))
}

// epoch is an hour before the start, so that no nanotime is 0, which
// means never.
var epoch = time.Now().Add(-time.Hour)

// nanotime is the session's clock, in ns. It reads the monotonic clock: a
// step of the wall clock, by NTP or after sleep, would otherwise skew round
// trips, or take a live peer for a silent one.
func nanotime() int64 { return int64(time.Since(epoch)) }

// keepalive checks the session at random intervals, so that nothing on
// the wire is timed by the session start. It pings only to measure the
// round-trip time that window tuning needs, while frames come in, and
// after two minutes of silence; a write after a silence carries a ping
// too (see probe). So a session at rest keeps no radio awake, while one
// whose connection died is found out, by a ping that hears nothing back,
// as soon as anything uses it.
func (s *Session) keepalive() {
	for {
		select {
		case <-time.After(tickMin + mrand.N(tickMin)):
		case <-s.done:
			return
		}
		s.check(nanotime())
	}
}

func (s *Session) check(now int64) {
	recv, pinged := s.lastRecv.Load(), s.pinged.Load()
	if pinged > recv && now-pinged > int64(pongTimeout) {
		s.fail(errSilent)
		return
	}
	if s.busy.Swap(false) || now-recv > int64(silentPing) {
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

// probe pings, before a write, if the session has been silent, or never
// pinged: the first ping times the first round trip.
func (s *Session) probe() {
	now := nanotime()
	if s.pinged.Load() == 0 || now-s.lastRecv.Load() > int64(probeAfter) {
		s.ping(now)
	}
}

// ping pings unless a ping is unanswered: nothing came since it went out.
func (s *Session) ping(now int64) {
	if s.pinged.Load() <= s.lastRecv.Load() {
		s.sendPing(now)
	}
}

func (s *Session) sendPing(now int64) {
	s.pinged.Store(now)
	s.control(framePing, 0, binary.BigEndian.AppendUint64(nil, uint64(now)), nil)
}

// addr returns an address of the underlying connection, if it has one.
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
