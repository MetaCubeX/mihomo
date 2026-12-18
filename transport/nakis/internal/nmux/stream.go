package nmux

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

type Stream struct {
	sess *Session
	id   uint32
	kind byte
	addr []byte

	mu        sync.Mutex
	buf       []byte
	off       int
	unacked   int
	window    int
	epoch     time.Time
	credit    int
	out       []byte
	taken     int
	rerr      error
	werr      error
	finSent   bool
	halfTimer *time.Timer
	finRecv   bool
	closed    bool
	dgrams    [][]byte
	charged   int

	readable, writable chan struct{}
	rdl, wdl           deadline

	wlock      sync.Mutex
	queued     bool
	queueSmall bool
	next       *Stream
}

var errWriteClosed = errors.New("mux: write after CloseWrite")

func newStream(s *Session, id uint32, kind byte, addr []byte) *Stream {
	w := s.initialWindow
	if h := int(s.windowHint.Load()); h > w && h <= s.maxWindow {
		w = h
	}
	return &Stream{
		sess: s, id: id, kind: kind, addr: addr,
		window: w, credit: w, epoch: time.Now(),
		readable: make(chan struct{}, 1), writable: make(chan struct{}, 1),
	}
}

func (st *Stream) Kind() byte   { return st.kind }
func (st *Stream) Addr() []byte { return st.addr }

func notify(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

func (st *Stream) wait(c chan struct{}, d *deadline) error {
	select {
	case <-c:
		return nil
	case <-d.wait():
		return os.ErrDeadlineExceeded
	case <-st.sess.done:
		return st.sess.Err()
	}
}

func (st *Stream) Read(p []byte) (int, error) {
	for {
		st.mu.Lock()
		if st.off < len(st.buf) {
			n := copy(p, st.buf[st.off:])
			st.off += n
			st.releaseLocked(n)
			if st.off == len(st.buf) {
				st.off = 0
				st.buf = nil
			}
			inc := st.consumed(n)
			st.mu.Unlock()
			if inc > 0 {
				st.sess.control(frameWindow, st.id, binary.BigEndian.AppendUint32(nil, uint32(inc)), nil)
			}
			return n, nil
		}
		err := st.rerr
		st.mu.Unlock()
		if err != nil {
			return 0, err
		}
		if err := st.wait(st.readable, &st.rdl); err != nil {
			return 0, err
		}
	}
}

func (st *Stream) consumed(n int) int {
	if st.unacked += n; st.unacked < st.window/4 {
		return 0
	}
	inc := st.unacked
	st.unacked = 0
	now := time.Now()
	rtt := st.sess.rtt.Load()
	if st.window < st.sess.maxWindow && float64(now.Sub(st.epoch))*float64(st.window) < float64(inc)*2*float64(rtt) {
		newWin := st.window * 2
		if newWin > st.sess.maxWindow {
			newWin = st.sess.maxWindow
		}
		if newWin > st.window {
			inc += newWin - st.window
			st.window = newWin
		}
	}
	st.epoch = now
	return inc
}

func (st *Stream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	st.wlock.Lock()
	defer st.wlock.Unlock()
	st.mu.Lock()
	if st.werr != nil {
		st.mu.Unlock()
		return 0, st.werr
	}
	st.out, st.taken = p, 0
	ready := st.credit > 0
	st.mu.Unlock()
	if ready {
		st.sess.schedule(st)
	}
	for {
		err := st.wait(st.writable, &st.wdl)
		st.mu.Lock()
		if err == nil {
			err = st.werr
		}
		if len(st.out) == 0 || err != nil {
			n := st.taken
			if st.halfTimer != nil {
				st.halfTimer.Stop()
				st.halfTimer = nil
			}
			st.out = nil
			st.mu.Unlock()
			if n == len(p) {
				err = nil
			}
			return n, err
		}
		st.mu.Unlock()
	}
}

func (st *Stream) take(b []byte, frame int) ([]byte, bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if frame <= 0 || frame > maxPayload {
		frame = maxPayload
	}
	n := min(len(st.out), st.credit, frame)
	if n == 0 {
		return b, false
	}
	b = appendFrame(b, frameData, st.id, st.out[:n], nil)
	st.out, st.taken, st.credit = st.out[n:], st.taken+n, st.credit-n
	if len(st.out) == 0 {
		notify(st.writable)
		return b, false
	}
	return b, st.credit > 0
}

func (st *Stream) CloseWrite() error {
	st.wlock.Lock()
	defer st.wlock.Unlock()
	st.mu.Lock()
	if st.werr != nil {
		st.mu.Unlock()
		return nil
	}
	st.werr, st.finSent = errWriteClosed, true
	done := st.finRecv
	if !done {
		st.halfTimer = time.AfterFunc(st.sess.halfClose, func() { _ = st.Close() })
	}
	st.mu.Unlock()
	notify(st.writable)
	st.sess.control(frameFin, st.id, nil, nil)
	if done {
		st.sess.remove(st.id)
	}
	return nil
}

func (st *Stream) Close() error {
	st.mu.Lock()
	if st.closed {
		st.mu.Unlock()
		return nil
	}
	st.closed = true
	graceful, finSent := st.finRecv, st.finSent
	st.end(net.ErrClosed)
	st.releaseLocked(st.charged)
	st.buf, st.dgrams = nil, nil
	st.mu.Unlock()
	switch {
	case !graceful:
		st.sess.control(frameReset, st.id, nil, nil)
	case !finSent:
		st.sess.control(frameFin, st.id, nil, nil)
	}
	st.sess.remove(st.id)
	return nil
}

func (st *Stream) end(err error) {
	if st.rerr == nil {
		st.rerr = err
	}
	if st.werr == nil {
		st.werr = err
	}
	if st.halfTimer != nil {
		st.halfTimer.Stop()
		st.halfTimer = nil
	}
	st.out = nil
	notify(st.readable)
	notify(st.writable)
}

func (st *Stream) chargeLocked(n int) bool {
	if n <= 0 {
		return true
	}
	if st.sess.budget != nil && !st.sess.budget(int64(n)) {
		return false
	}
	st.charged += n
	return true
}

func (st *Stream) releaseLocked(n int) {
	if n <= 0 {
		return
	}
	if n > st.charged {
		n = st.charged
	}
	if n <= 0 {
		return
	}
	if st.sess.budget != nil {
		st.sess.budget(-int64(n))
	}
	st.charged -= n
}

func (st *Stream) receive(p []byte) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.closed {
		return nil
	}
	if st.finRecv || len(st.buf)-st.off+len(p) > st.window {
		return errProtocol
	}
	if !st.chargeLocked(len(p)) {
		return errProtocol
	}
	if st.off > 0 && len(st.buf)+len(p) > cap(st.buf) {
		st.buf = st.buf[:copy(st.buf, st.buf[st.off:])]
		st.off = 0
	}
	st.buf = append(st.buf, p...)
	notify(st.readable)
	return nil
}

func (st *Stream) receiveFin() {
	st.mu.Lock()
	st.finRecv = true
	if st.halfTimer != nil {
		st.halfTimer.Stop()
		st.halfTimer = nil
	}
	if st.rerr == nil {
		st.rerr = io.EOF
	}
	done := st.finSent
	st.mu.Unlock()
	notify(st.readable)
	if done {
		st.sess.remove(st.id)
	}
}

func (st *Stream) addCredit(n int) bool {
	if n <= 0 {
		return true
	}
	st.mu.Lock()
	limit := st.sess.maxWindow
	if limit <= 0 {
		limit = st.window
	}
	if st.credit > limit-n {
		st.mu.Unlock()
		return false
	}
	st.credit += n
	pending := len(st.out) > 0
	st.mu.Unlock()
	if pending {
		st.sess.schedule(st)
	}
	return true
}

func (st *Stream) abort() {
	st.mu.Lock()
	if st.halfTimer != nil {
		st.halfTimer.Stop()
		st.halfTimer = nil
	}
	st.end(ErrReset)
	st.releaseLocked(st.charged)
	st.buf, st.off, st.dgrams = nil, 0, nil
	st.mu.Unlock()
	st.sess.remove(st.id)
}

func (st *Stream) refuse() {
	st.abort()
	st.sess.control(frameReset, st.id, nil, nil)
}

func (st *Stream) receiveDgram(p []byte) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.closed || len(st.dgrams) >= dgramBacklog {
		return
	}
	if !st.chargeLocked(len(p)) {
		return
	}
	st.dgrams = append(st.dgrams, append([]byte(nil), p...))
	notify(st.readable)
}

func (st *Stream) ReadDatagram() ([]byte, error) {
	for {
		st.mu.Lock()
		if len(st.dgrams) > 0 {
			d := st.dgrams[0]
			st.dgrams[0] = nil
			st.dgrams = st.dgrams[1:]
			st.releaseLocked(len(d))
			st.mu.Unlock()
			return d, nil
		}
		err := st.rerr
		st.mu.Unlock()
		if err != nil {
			return nil, err
		}
		if err := st.wait(st.readable, &st.rdl); err != nil {
			return nil, err
		}
	}
}

func (st *Stream) WriteDatagram(p []byte) error {
	if len(p) > maxPayload {
		return errors.New("mux: datagram too large")
	}
	st.mu.Lock()
	err := st.werr
	st.mu.Unlock()
	if err != nil {
		return err
	}
	st.sess.datagram(st.id, p)
	return nil
}

func (st *Stream) LocalAddr() net.Addr  { return st.sess.addr(false) }
func (st *Stream) RemoteAddr() net.Addr { return st.sess.addr(true) }

func (st *Stream) SetDeadline(t time.Time) error {
	st.rdl.set(t)
	st.wdl.set(t)
	return nil
}
func (st *Stream) SetReadDeadline(t time.Time) error  { st.rdl.set(t); return nil }
func (st *Stream) SetWriteDeadline(t time.Time) error { st.wdl.set(t); return nil }

func (st *Stream) Abort() error {
	st.mu.Lock()
	if st.closed {
		st.mu.Unlock()
		return nil
	}
	st.closed = true
	if st.halfTimer != nil {
		st.halfTimer.Stop()
		st.halfTimer = nil
	}
	st.end(ErrReset)
	st.releaseLocked(st.charged)
	st.buf, st.dgrams = nil, nil
	st.mu.Unlock()
	st.sess.control(frameReset, st.id, nil, nil)
	st.sess.remove(st.id)
	return nil
}
