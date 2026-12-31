package tsubasa

import (
	"io"
	"net"
	"os"
	"sort"
	"time"

	"github.com/metacubex/mihomo/common/pool"
)

const (
	resetRejected      = 1
	resetProtocolError = 2
	resetEnded         = 3 // the local connection ended before FIN
	resetStopped       = 4 // the peer is still sending to a closed stream
	maxStreamSegments  = 32768
)

// ResetError carries the reason sent by the peer. It matches ErrReset.
type ResetError struct{ Code byte }

func (e *ResetError) Error() string { return ErrReset.Error() }
func (e *ResetError) Unwrap() error { return ErrReset }

// A signal wakes every waiter. The condition and the channel are always
// checked under the same lock, so setting a new deadline also wakes old waits.
type signal struct {
	ch chan struct{}
}

func (s *signal) wait() <-chan struct{} {
	if s.ch == nil {
		s.ch = make(chan struct{})
	}
	return s.ch
}

func (s *signal) wake() {
	if s.ch != nil {
		close(s.ch)
		s.ch = nil
	}
}

func waitFor(ch <-chan struct{}, deadline time.Time) error {
	if deadline.IsZero() {
		<-ch
		return nil
	}
	delay := time.Until(deadline)
	if delay <= 0 {
		return os.ErrDeadlineExceeded
	}
	t := time.NewTimer(delay)
	defer t.Stop()
	select {
	case <-ch:
		return nil
	case <-t.C:
		return os.ErrDeadlineExceeded
	}
}

type segment struct {
	offset uint64
	data   []byte
	buffer *packetBuffer
}

// Keep queued writes in pooled blocks so refilling a partially drained
// stream doesn't copy its entire backlog under the session lock.
type streamBuffer struct {
	blocks     [][]byte
	head, size int
}

func (b *streamBuffer) Len() int { return b.size }

func (b *streamBuffer) write(p []byte) {
	const minBlock, maxBlock = 4 << 10, 32 << 10
	b.size += len(p)
	for len(p) != 0 {
		last := len(b.blocks) - 1
		if last < 0 || len(b.blocks[last]) == cap(b.blocks[last]) {
			// The pool rounds capacity up to a power of two. Small
			// requests can use a smaller block than a sustained transfer.
			size := min(max(b.size, minBlock), maxBlock)
			b.blocks = append(b.blocks, pool.Get(size)[:0])
			last++
		}
		tail := b.blocks[last]
		n := min(len(p), cap(tail)-len(tail))
		b.blocks[last] = append(tail, p[:n]...)
		p = p[n:]
	}
}

func (b *streamBuffer) take(dst []byte, n int) []byte {
	b.size -= n
	for n > 0 {
		block := b.blocks[0]
		k := min(n, len(block)-b.head)
		dst = append(dst, block[b.head:b.head+k]...)
		n -= k
		b.head += k
		if b.head == len(block) {
			pool.Put(block)
			b.blocks[0] = nil
			b.blocks = b.blocks[1:]
			b.head = 0
		}
	}
	return dst
}

func (b *streamBuffer) reset() {
	for _, block := range b.blocks {
		pool.Put(block)
	}
	*b = streamBuffer{}
}

// Conn carries one TCP byte stream or one connected UDP flow. A UDP read
// consumes exactly one message, even if the caller supplied a short buffer.
type Conn struct {
	*mux
	id                          uint64
	index                       int // position in mux.live
	opened, udp                 bool
	active                      time.Time
	closed                      error
	readClosed, writeClosed     bool
	readDeadline, writeDeadline time.Time
	readable, writeReady        signal
	sendMax, written, creditAt  uint64
	peerTold                    bool
	recvMax, high, read         uint64
	receiverCredit
	segments       []segment
	fin            bool
	packets        []incomingDatagram
	packetBytes    int
	readingPackets bool
	pc             *PacketConn
	destination    net.Addr

	// The sender holds these until a path is available. Numbering a
	// packet here would put a new request behind every queued bulk write.
	output                             streamBuffer
	opening                            []byte
	listed, finPending                 bool
	unacked                            int
	openAcked, finAcked                bool
	resetSent, resetAcked, peerSending bool
	cut                                bool
	awaitingReply                      bool
	recent, answer                     uint64
}

var _ net.Conn = (*Conn)(nil)

func (c *Conn) LocalAddr() net.Addr {
	return c.local
}

func (c *Conn) RemoteAddr() net.Addr {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.remote
}

func (c *Conn) receive(offset uint64, data []byte, fin bool, buf *packetBuffer) {
	end := offset + uint64(len(data))
	if len(data) > 0 {
		c.answer = 0
	}
	if len(data) > 0 || fin {
		c.expectReply(false)
	}
	if end < offset || end > c.recvMax+max(uint64(streamWindow), c.limits.initial)-c.limits.initial || c.fin && end > c.high || fin && end < c.high {
		c.abort(errMalformed, resetProtocolError)
		return
	}
	if end > c.high {
		n := end - c.high
		if c.received+n > c.mux.recvLimit() {
			c.abort(errMalformed, resetProtocolError)
			return
		}
		c.received += n
		c.high = end
	}
	if fin {
		c.fin = true
	}
	if c.readClosed {
		if end > c.contiguous && len(data) != 0 && !c.resetSent {
			c.peerSending = true
		}
		c.mux.consume(c.high - c.read)
		c.read = c.high
		c.reap()
		return
	}
	if end > c.read && len(data) > 0 {
		n := len(c.segments)
		at := n
		if n > 0 && c.segments[n-1].offset >= offset {
			at = sort.Search(n, func(i int) bool { return c.segments[i].offset >= offset })
		}
		if at < n && c.segments[at].offset == offset {
			if len(c.segments[at].data) < len(data) {
				c.segments[at].buffer.release()
				c.segments[at].buffer = buf.retain()
				c.segments[at].data = data
			}
		} else if n >= maxStreamSegments {
			c.abort(errMalformed, resetProtocolError)
			return
		} else {
			c.segments = append(c.segments, segment{})
			copy(c.segments[at+1:], c.segments[at:])
			c.segments[at] = segment{offset: offset, data: data, buffer: buf.retain()}
		}
		if offset <= c.contiguous && end > c.contiguous {
			c.contiguous = end
			for _, next := range c.segments[at+1:] {
				if next.offset > c.contiguous {
					break
				}
				c.contiguous = max(c.contiguous, next.offset+uint64(len(next.data)))
			}
		}
	}
	c.readable.wake()
	if fin {
		c.reap()
	}
}

func (c *Conn) Read(b []byte) (int, error) {
	data, err := c.readPayload(b)
	if c.udp {
		return copy(b, data), err
	}
	return len(data), err
}

// ReadDatagram returns one complete UDP payload owned by the caller.
func (c *Conn) ReadDatagram() ([]byte, error) {
	if !c.udp {
		return nil, ErrNoDatagrams
	}
	return c.readPayload(nil)
}

func (c *Conn) readPayload(b []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for {
		if c.readClosed {
			if c.closed != nil {
				return nil, c.closed
			}
			return nil, net.ErrClosed
		}
		if !c.readDeadline.IsZero() && !time.Now().Before(c.readDeadline) {
			return nil, os.ErrDeadlineExceeded
		}
		if c.udp {
			c.readingPackets = true
			if len(c.packets) > 0 {
				return c.popDatagram(), nil
			}
		} else if len(b) == 0 {
			return nil, c.closed
		} else if n := c.readBytes(b); n > 0 {
			c.reap()
			return b[:n], nil
		}
		if c.fin && c.read == c.high {
			return nil, io.EOF
		}
		if c.closed != nil {
			return nil, c.closed
		}
		if c.err != nil {
			return nil, c.err
		}
		ch, deadline := c.readable.wait(), c.readDeadline
		c.mu.Unlock()
		err := waitFor(ch, deadline)
		c.mu.Lock()
		if err != nil && c.readDeadline.Equal(deadline) {
			return nil, err
		}
	}
}

func (c *Conn) readBytes(b []byte) int {
	n := 0
	for n < len(b) && len(c.segments) > 0 {
		s := &c.segments[0]
		if s.offset > c.read {
			break
		}
		skip := c.read - s.offset
		if skip < uint64(len(s.data)) {
			taken := copy(b[n:], s.data[skip:])
			n += taken
			c.read += uint64(taken)
			if skip+uint64(taken) < uint64(len(s.data)) {
				break
			}
		}
		s.buffer.release()
		*s = segment{}
		c.segments = c.segments[1:]
	}
	if n > 0 && c.closed == nil {
		c.mux.consume(uint64(n))
		if !c.fin && c.creditDue() {
			c.reschedule()
		}
	}
	return n
}

func (c *Conn) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.write(b)
}

// UDP writers share the available paths. A TCP writer waits only for space
// in its own stream, even when other streams on the same mux are busy.
func (c *Conn) writeSignal() *signal {
	if c.udp {
		return &c.session.writable
	}
	return &c.writeReady
}

func (c *Conn) write(b []byte) (int, error) {
	n := 0
	for {
		switch {
		case c.closed != nil:
			return n, c.closed
		case c.err != nil:
			return n, c.err
		case c.writeClosed:
			return n, net.ErrClosed
		case !c.writeDeadline.IsZero() && !time.Now().Before(c.writeDeadline):
			return n, os.ErrDeadlineExceeded
		case c.udp && c.activePaths == 0 && c.plan != nil:
			c.reschedule()
		case c.udp:
			ok, err := c.sendDatagram(b)
			if err != nil {
				return 0, err
			}
			if ok {
				c.active = time.Now()
				return len(b), nil
			}
		case len(b) == n:
			return n, nil
		default:
			if c.output.Len() == 0 {
				c.tx.writers++
				c.queue()
			}
			space := c.sendAllowance(c.tx.writers) - c.output.Len()
			if space <= 0 {
				break
			}
			size := min(len(b)-n, space)
			c.output.write(b[n : n+size])
			c.tx.backlog += size
			n += size
			continue
		}
		ch, deadline := c.writeSignal().wait(), c.writeDeadline
		c.mu.Unlock()
		err := waitFor(ch, deadline)
		c.mu.Lock()
		if err != nil && c.writeDeadline.Equal(deadline) {
			return n, err
		}
	}
}

func (c *Conn) queue() {
	if !c.listed {
		c.listed = true
		c.tx.ready = append(c.tx.ready, c)
	}
	c.reschedule()
}

func (c *Conn) closeWrite() {
	if !c.writeClosed && c.closed == nil && c.err == nil {
		c.writeClosed = true
		c.finPending = true
		c.queue()
		c.writeSignal().wake()
	}
}

func (c *Conn) CloseWrite() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closeWrite()
	return nil
}

func (c *Conn) closeRead() {
	if !c.readClosed {
		c.readClosed = true
		if c.pc == nil {
			c.queuedBytes -= c.packetBytes + len(c.packets)*packetCost
			c.packets, c.packetBytes = nil, 0
		}
		for _, seg := range c.segments {
			seg.buffer.release()
		}
		c.segments = nil
		if c.closed == nil {
			c.mux.consume(c.high - c.read)
		}
		c.read = c.high
		c.readable.wake()
	}
}

func (c *Conn) CloseRead() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closeRead()
	return nil
}

func (c *Conn) finish(err error) {
	c.closeRead()
	c.setClosed(err)
}

func (c *Conn) setClosed(err error) {
	if c.closed != nil {
		return
	}
	c.closed = err
	c.readable.wake()
	c.writeSignal().wake()
	if c.pc != nil {
		if c.pc.flows[c.destination.String()] == c {
			delete(c.pc.flows, c.destination.String())
		}
	}
	c.reap()
}

// A locally closed stream still owns the answer it queued. A reset sent
// before the last repair could cause the other end to discard that answer.
func (c *Conn) reap() {
	if c.streams[c.id] != c {
		return
	}
	switch {
	case c.resetSent:
		if c.resetAcked {
			c.forget(c.id, c.high)
		}
	case c.cut:
		if c.unacked == 0 && (c.output.Len() == 0 || c.written >= c.sendMax) {
			c.abort(ErrReset, resetEnded)
		}
	case !c.finAcked || c.unacked != 0:
	case c.peerSending:
		c.abort(net.ErrClosed, resetStopped)
	case c.fin && c.read == c.high && c.contiguous == c.high:
		c.forget(c.id, c.high)
	}
}

// A normal close leaves the queued bytes and FIN with the sender. A reset
// cancels both. Only bytes already assigned to packets cost peer credit.
func (c *Conn) discardOutput() {
	c.expectReply(false)
	if n := c.output.Len(); n != 0 {
		c.tx.writers--
		c.tx.backlog -= n
	}
	c.output.reset()
	c.opening, c.finPending = nil, false
	c.writeSignal().wake()
}

func (c *Conn) reset(err error) {
	c.abort(err, resetRejected)
}

// Reset immediately aborts both directions, including any queued output.
// Code 1 reports that the requested connection could not be opened.
func (c *Conn) Reset(code byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed == nil {
		c.abort(ErrReset, code)
	}
}

// Cut reports a broken connection after the peer has acknowledged everything
// already written that fits its stream window. A subsequent Close must not
// turn that failure into a FIN.
func (c *Conn) Cut() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed == nil && c.err == nil {
		c.cut, c.finPending = true, false
		c.finish(ErrReset)
	}
}

func (c *Conn) abort(err error, code byte) {
	if c.resetSent || c.err != nil {
		return
	}
	c.resetSent = true
	c.sendReliable(append(appendInts([]byte{streamReset}, c.id), code))
	c.discardOutput()
	c.finish(err)
}

func (c *Conn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closeWrite()
	c.finish(net.ErrClosed)
	return nil
}

func (c *Conn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.readDeadline, c.writeDeadline = t, t
	c.readable.wake()
	c.writeSignal().wake()
	return nil
}

func (c *Conn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.readDeadline = t
	c.readable.wake()
	return nil
}

func (c *Conn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.writeDeadline = t
	c.writeSignal().wake()
	return nil
}
