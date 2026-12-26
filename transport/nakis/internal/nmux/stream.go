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

type Wisp struct {
	sess *Den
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
	halfSeq   uint64
	halfLast  time.Time
	finRecv   bool
	closed    bool
	dgrams    [][]byte
	charged   int

	readable, writable chan struct{}
	rdl, wdl           deadline

	wlock      sync.Mutex
	queued     bool
	queueSmall bool
	next       *Wisp
}

var errWriteClosed = errors.New("mux: write after CloseWrite")

func newWisp(s *Den, id uint32, kind byte, addr []byte) *Wisp {
	w := s.initialWindow
	if h := int(s.windowHint.Load()); h > w && h <= s.maxWindow {
		w = h
	}
	w = max(safeInitialCredit, min(w, s.maxWindow))
	st := &Wisp{
		sess: s, id: id, kind: kind, addr: addr,
		window: w, credit: safeInitialCredit, epoch: time.Now(),
		readable: make(chan struct{}, 1), writable: make(chan struct{}, 1),
	}
	return st
}

func (st *Wisp) announceWindow() error {
	st.mu.Lock()
	inc := st.window - safeInitialCredit
	st.mu.Unlock()
	if inc <= 0 {
		return nil
	}
	return st.sess.control(frameWindow, st.id, binary.BigEndian.AppendUint32(nil, uint32(inc)), nil)
}

func (st *Wisp) Kind() byte   { return st.kind }
func (st *Wisp) Addr() []byte { return st.addr }

func notify(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

func (st *Wisp) wait(c chan struct{}, d *deadline) error {
	select {
	case <-c:
		return nil
	case <-d.wait():
		return os.ErrDeadlineExceeded
	case <-st.sess.done:
		return st.sess.Err()
	}
}

func (st *Wisp) Read(p []byte) (int, error) {
	if st.kind != KindFlow {
		return 0, errKind
	}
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
			finished := st.finishLocked()
			st.mu.Unlock()
			if finished {
				st.sess.remove(st.id)
			}
			if inc > 0 && !finished {
				st.sess.control(frameWindow, st.id, binary.BigEndian.AppendUint32(nil, uint32(inc)), nil)
			}
			return n, nil
		}
		err := st.rerr
		finished := false
		if err != nil {
			finished = st.finishLocked()
		}
		st.mu.Unlock()
		if finished {
			st.sess.remove(st.id)
		}
		if err != nil {
			return 0, err
		}
		if err := st.wait(st.readable, &st.rdl); err != nil {
			return 0, err
		}
	}
}

func (st *Wisp) consumed(n int) int {
	threshold := max(1, min(st.window/4, safeInitialCredit))
	if st.unacked += n; st.unacked < threshold {
		return 0
	}
	inc := st.unacked
	st.unacked = 0
	now := time.Now()
	rtt := st.sess.rtt.Load()
	if st.window < st.sess.maxWindow && float64(now.Sub(st.epoch))*float64(st.window) < float64(inc)*2*float64(rtt) {
		newWin := min(st.window*2, st.sess.maxWindow)
		inc += newWin - st.window
		st.window = newWin
	}
	st.epoch = now
	return inc
}

func (st *Wisp) Write(p []byte) (int, error) {
	if st.kind != KindFlow {
		return 0, errKind
	}
	if len(p) == 0 {
		return 0, nil
	}
	st.wlock.Lock()
	defer st.wlock.Unlock()
	if err := st.sess.Err(); err != nil {
		return 0, err
	}
	st.mu.Lock()
	if st.werr != nil {
		err := st.werr
		st.mu.Unlock()
		return 0, err
	}
	st.out, st.taken = p, 0
	ready := st.credit > 0
	st.mu.Unlock()
	if ready {
		st.sess.schedule(st)
	}
	for {
		cause := st.wait(st.writable, &st.wdl)
		st.mu.Lock()
		if werr := st.werr; werr != nil {
			n := st.taken
			st.finishWriteLocked()
			st.mu.Unlock()
			return n, werr
		}
		if cause != nil {
			n := st.taken
			st.finishWriteLocked()
			st.mu.Unlock()
			if serr := st.sess.Err(); serr != nil {
				return n, serr
			}
			if n == len(p) && errors.Is(cause, os.ErrDeadlineExceeded) {
				return n, nil
			}
			return n, cause
		}
		if len(st.out) == 0 {
			n := st.taken
			st.finishWriteLocked()
			st.mu.Unlock()
			if n == len(p) {
				return n, nil
			}
			return n, io.ErrShortWrite
		}
		st.mu.Unlock()
	}
}

func (st *Wisp) finishWriteLocked() {
	st.stopHalfLocked()
	st.out = nil
}

func (st *Wisp) take(b []byte, frame int) ([]byte, bool) {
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
	st.touchHalfLocked()
	if len(st.out) == 0 {
		notify(st.writable)
		return b, false
	}
	return b, st.credit > 0
}

func (st *Wisp) CloseWrite() error {
	if st.kind != KindFlow {
		return errKind
	}
	st.wlock.Lock()
	defer st.wlock.Unlock()
	st.mu.Lock()
	if st.werr != nil {
		werr, closed := st.werr, st.closed
		already := !closed && st.finSent && errors.Is(werr, errWriteClosed)
		st.mu.Unlock()
		if already {
			if err := st.sess.Err(); err != nil {
				return err
			}
			return nil
		}
		if closed {
			if errors.Is(werr, ErrReset) {
				return ErrReset
			}
			return net.ErrClosed
		}
		return werr
	}
	st.werr, st.finSent = errWriteClosed, true
	finished := false
	if st.finRecv {
		finished = st.finishLocked()
	} else {
		st.armHalfTimerLocked()
	}
	st.mu.Unlock()
	notify(st.writable)
	err := st.sess.control(frameFin, st.id, nil, nil)
	if err == nil {
		err = st.sess.Err()
	}
	if err != nil {
		st.abortWith(err)
		return err
	}
	if finished {
		st.sess.remove(st.id)
	}
	return nil
}

func (st *Wisp) armHalfTimerLocked() {
	if st.halfTimer != nil || st.closed || st.finRecv || !st.finSent {
		return
	}
	st.halfSeq++
	seq := st.halfSeq
	st.halfLast = time.Now()
	st.halfTimer = time.AfterFunc(st.sess.halfClose, func() { st.halfExpired(seq) })
}

func (st *Wisp) touchHalfLocked() {
	if st.finSent && !st.finRecv && !st.closed {
		st.halfLast = time.Now()
	}
}

func (st *Wisp) stopHalfLocked() {
	if st.halfTimer != nil {
		st.halfTimer.Stop()
		st.halfTimer = nil
	}
	st.halfSeq++
	st.halfLast = time.Time{}
}

func (st *Wisp) halfExpired(seq uint64) {
	st.mu.Lock()
	if st.closed || st.finRecv || !st.finSent || st.halfSeq != seq {
		st.mu.Unlock()
		return
	}
	wait := st.sess.halfClose - time.Since(st.halfLast)
	if wait > 0 {
		st.mu.Unlock()
		time.AfterFunc(wait, func() { st.halfExpired(seq) })
		return
	}
	st.mu.Unlock()
	_ = st.Abort()
}

func (st *Wisp) abortWith(err error) bool {
	st.mu.Lock()
	if st.closed {
		st.mu.Unlock()
		return false
	}
	st.closed = true
	st.finishWriteLocked()
	st.rerr, st.werr = err, err
	st.end(err)
	st.releaseLocked(st.charged)
	st.buf, st.off, st.dgrams = nil, 0, nil
	st.mu.Unlock()
	st.sess.remove(st.id)
	return true
}

func (st *Wisp) finishLocked() bool {
	if st.closed || !st.finSent || !st.finRecv || st.off < len(st.buf) || len(st.dgrams) > 0 || len(st.out) > 0 {
		return false
	}
	st.closed = true
	st.stopHalfLocked()
	st.releaseLocked(st.charged)
	st.buf = nil
	st.off = 0
	return true
}

func (st *Wisp) Close() error {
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
	case !graceful && !finSent:
		st.sess.control(frameReset, st.id, nil, nil)
	case !finSent:
		st.sess.control(frameFin, st.id, nil, nil)
	}
	st.sess.remove(st.id)
	return nil
}

func (st *Wisp) end(err error) {
	if st.rerr == nil {
		st.rerr = err
	}
	if st.werr == nil {
		st.werr = err
	}
	st.stopHalfLocked()
	st.out = nil
	notify(st.readable)
	notify(st.writable)
}

func (st *Wisp) chargeLocked(n int) bool {
	if n <= 0 {
		return true
	}
	if st.sess.budget != nil && !st.sess.budget(int64(n)) {
		return false
	}
	st.charged += n
	return true
}

func (st *Wisp) releaseLocked(n int) {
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

func (st *Wisp) receive(p []byte) error {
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
	if len(p) > 0 {
		st.touchHalfLocked()
	}
	notify(st.readable)
	return nil
}

func (st *Wisp) receiveFin() {
	st.mu.Lock()
	st.finRecv = true
	st.stopHalfLocked()
	if st.rerr == nil {
		st.rerr = io.EOF
	}
	finished := st.finishLocked()
	st.mu.Unlock()
	notify(st.readable)
	if finished {
		st.sess.remove(st.id)
	}
}

func (st *Wisp) addCredit(n int) bool {
	if n <= 0 {
		return true
	}
	st.mu.Lock()
	if st.credit > maxStreamWindow-n {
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

func (st *Wisp) abort() { st.abortWith(ErrReset) }

func (st *Wisp) refuse() {
	if st.abortWith(ErrReset) {
		st.sess.control(frameReset, st.id, nil, nil)
	}
}

func (st *Wisp) receiveDgram(p []byte) {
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

func (st *Wisp) ReadPuff() ([]byte, error) {
	if st.kind != KindPuff {
		return nil, errKind
	}
	for {
		st.mu.Lock()
		if len(st.dgrams) > 0 {
			d := st.dgrams[0]
			st.dgrams[0] = nil
			st.dgrams = st.dgrams[1:]
			st.releaseLocked(len(d))
			finished := st.finishLocked()
			st.mu.Unlock()
			if finished {
				st.sess.remove(st.id)
			}
			return d, nil
		}
		err := st.rerr
		finished := false
		if err != nil {
			finished = st.finishLocked()
		}
		st.mu.Unlock()
		if finished {
			st.sess.remove(st.id)
		}
		if err != nil {
			return nil, err
		}
		if err := st.wait(st.readable, &st.rdl); err != nil {
			return nil, err
		}
	}
}

func (st *Wisp) WritePuff(p []byte) error {
	if st.kind != KindPuff {
		return errKind
	}
	if len(p) == 0 {
		return errors.New("mux: empty datagram")
	}
	if len(p) > maxPayload {
		return errors.New("mux: datagram too large")
	}
	st.mu.Lock()
	err := st.werr
	st.mu.Unlock()
	if err != nil {
		return err
	}
	return st.sess.puffIt(st.id, p)
}

func (st *Wisp) LocalAddr() net.Addr  { return st.sess.addr(false) }
func (st *Wisp) RemoteAddr() net.Addr { return st.sess.addr(true) }

func (st *Wisp) SetDeadline(t time.Time) error {
	st.rdl.set(t)
	st.wdl.set(t)
	return nil
}
func (st *Wisp) SetReadDeadline(t time.Time) error  { st.rdl.set(t); return nil }
func (st *Wisp) SetWriteDeadline(t time.Time) error { st.wdl.set(t); return nil }

func (st *Wisp) Abort() error {
	if st.abortWith(ErrReset) {
		st.sess.control(frameReset, st.id, nil, nil)
	}
	return nil
}
