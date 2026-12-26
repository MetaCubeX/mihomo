//go:build !no_tsubasa

package tsubasa

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sort"
	"time"

	"github.com/metacubex/mihomo/common/net/deadline"
)

const (
	streamWindow = 8 << 20
	connWindow   = 32 << 20
	creditStep   = 256 << 10
	maxStreams   = 4096
)

type stream struct {
	c   *Client
	id  uint64
	udp *packetConn
	dst netip.AddrPort

	err                         error
	readDeadline, writeDeadline deadline.PipeDeadline
	sent, limit                 uint64
	writeClosed, limitSet       bool

	read, next, highest, lastCredit uint64
	fin                             bool
	input                           bytes.Buffer
	pending                         []segment
}

type segment struct {
	offset uint64
	data   []byte
}

func (c *Client) OpenStream(ctx context.Context, addr string) (net.Conn, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for c.blocked() {
		if err := c.wait(ctx.Done()); err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, err
		}
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	s, err := c.openLocked(addr)
	if err != nil {
		return nil, err
	}
	return s, nil
}

func (c *Client) openLocked(addr string) (*stream, error) {
	if c.err != nil {
		return nil, c.err
	}
	if len(addr) == 0 || len(addr) > 255 {
		return nil, net.InvalidAddrError("tsubasa: invalid target length")
	}
	if len(c.flows) >= maxStreams {
		return nil, errors.New("tsubasa: stream limit reached")
	}
	id := c.lastID + 2
	if c.lastID == 0 {
		id = 1
	}
	if err := c.send(streamFrame{kind: frameOpen, id: id, data: []byte(addr)}); err != nil {
		return nil, err
	}
	c.lastID = id
	// 客户端流号均为奇数，只追踪最近 maxStreams 条已关闭流的在途数据。
	if id > 2*maxStreams {
		delete(c.retired, id-2*maxStreams)
	}
	s := &stream{c: c, id: id, limit: c.initialMax, readDeadline: deadline.MakePipeDeadline(), writeDeadline: deadline.MakePipeDeadline()}
	c.flows[id] = s
	return s, nil
}

func (c *Client) deliver(f streamFrame) {
	s := c.flows[f.id]
	switch f.kind {
	case frameWindows:
		c.initialMax = f.id
		if !c.connLimitSet {
			c.connMax = f.value
		}
		for _, flow := range c.flows {
			if !flow.limitSet {
				flow.limit = f.id
			}
		}
		c.notify()
	case frameLimit:
		if f.id == 0 {
			if f.value > c.connMax {
				c.connMax = f.value
			}
			c.connLimitSet = true
		} else if s != nil && (!s.limitSet || f.value > s.limit) {
			s.limit, s.limitSet = f.value, true
		}
		c.notify()
	case frameReset:
		if s != nil {
			s.dropLocked(errors.New("tsubasa: stream reset by peer"))
		}
	case frameDatagram:
		if s != nil && s.udp != nil {
			select {
			case s.udp.input <- datagram{data: f.data, from: s.dst}:
			default: // 慢速 UDP 接收方不能阻塞同一会话的其他流。
			}
		}
	case frameData:
		if s == nil {
			c.lateData(f)
			return
		}
		if s.udp != nil {
			if f.fin {
				s.closeLocked()
			}
			return
		}
		if err := s.receive(f); err != nil {
			c.send(streamFrame{kind: frameReset, id: s.id, value: 1})
			s.dropLocked(err)
		}
	}
}

// 多路径和修复帧均可能让数据乱序到达。按偏移去重，仅向读端交付连续区间。
func (s *stream) receive(f streamFrame) error {
	c := s.c
	end := f.offset + uint64(len(f.data))
	if end < s.highest && f.fin || end > s.highest && s.fin || end > s.lastCredit+streamWindow {
		return errStreamPacket
	}
	if end > s.highest {
		delta := end - s.highest
		if delta > connWindow-c.buffered {
			return errStreamPacket
		}
		c.buffered += delta
		s.highest = end
	}
	if f.fin {
		s.fin = true
		c.notify()
	}
	if end <= s.next || len(f.data) == 0 {
		return nil
	}
	if f.offset > s.next {
		i := sort.Search(len(s.pending), func(i int) bool { return s.pending[i].offset >= f.offset })
		if i < len(s.pending) && s.pending[i].offset == f.offset && len(s.pending[i].data) >= len(f.data) {
			return nil
		}
		if len(s.pending) >= 8192 {
			return errStreamPacket
		}
		// 只保留未覆盖的部分，重复或重叠的数据不占用额外窗口。
		if i > 0 {
			prev := s.pending[i-1]
			start := prev.offset + uint64(len(prev.data))
			if start >= end {
				return nil
			}
			if start > f.offset {
				f.data = f.data[start-f.offset:]
				f.offset = start
			}
		}
		j := i
		for j < len(s.pending) && s.pending[j].offset < end {
			p := s.pending[j]
			if p.offset+uint64(len(p.data)) > end {
				f.data = f.data[:p.offset-f.offset]
				break
			}
			s.pending[j] = segment{}
			j++
		}
		if i == j {
			s.pending = append(s.pending, segment{})
			copy(s.pending[i+1:], s.pending[i:])
		} else {
			n := i + 1 + copy(s.pending[i+1:], s.pending[j:])
			for k := n; k < len(s.pending); k++ {
				s.pending[k] = segment{}
			}
			s.pending = s.pending[:n]
		}
		s.pending[i] = segment{f.offset, append([]byte(nil), f.data...)}
		return nil
	}
	s.input.Write(f.data[s.next-f.offset:])
	s.next = end
	for len(s.pending) > 0 && s.pending[0].offset <= s.next {
		p := s.pending[0]
		s.pending[0] = segment{}
		s.pending = s.pending[1:]
		if skip := s.next - p.offset; skip < uint64(len(p.data)) {
			n, _ := s.input.Write(p.data[skip:])
			s.next += uint64(n)
		}
	}
	c.notify()
	return nil
}

func (s *stream) Read(b []byte) (int, error) {
	c := s.c
	c.mu.Lock()
	defer c.mu.Unlock()
	for {
		if s.err != nil {
			return 0, s.err
		}
		timeout := s.readDeadline.Wait()
		select {
		case <-timeout:
			return 0, os.ErrDeadlineExceeded
		default:
		}
		if s.input.Len() > 0 {
			n, _ := s.input.Read(b)
			s.read += uint64(n)
			if s.input.Len() == 0 && s.input.Cap() > creditStep {
				s.input = bytes.Buffer{}
			}
			c.consume(uint64(n))
			if !s.fin && s.read-s.lastCredit >= creditStep {
				s.lastCredit = s.read
				c.send(streamFrame{kind: frameLimit, id: s.id, value: s.read + streamWindow})
			}
			return n, nil
		}
		if s.fin && s.next == s.highest {
			return 0, io.EOF
		}
		if c.err != nil {
			return 0, c.err
		}
		if len(b) == 0 {
			return 0, nil
		}
		if err := c.wait(timeout); err != nil {
			return 0, err
		}
	}
}

func (c *Client) consume(n uint64) {
	c.buffered -= n
	c.credit(n)
}

// 本地 Close 后，对端在途数据仍会占用共享窗口。只归还新增区间，避免重复计数。
type retiredStream struct{ highest, limit uint64 }

func (c *Client) lateData(f streamFrame) {
	prev, ok := c.retired[f.id]
	end := f.offset + uint64(len(f.data))
	if !ok || end < prev.highest || end > prev.limit {
		return
	}
	c.credit(end - prev.highest)
	if f.fin {
		delete(c.retired, f.id)
	} else {
		prev.highest = end
		c.retired[f.id] = prev
	}
}

func (c *Client) credit(n uint64) {
	c.consumed += n
	if c.consumed-c.lastCredit >= creditStep {
		c.lastCredit = c.consumed
		c.send(streamFrame{kind: frameLimit, value: c.consumed + connWindow})
	}
}

func (s *stream) Write(b []byte) (int, error) {
	c := s.c
	c.mu.Lock()
	defer c.mu.Unlock()
	written := 0
	for {
		if s.err != nil {
			return written, s.err
		}
		if s.writeClosed {
			return written, net.ErrClosed
		}
		if c.err != nil {
			return written, c.err
		}
		if len(b) == 0 {
			return written, nil
		}
		timeout := s.writeDeadline.Wait()
		select {
		case <-timeout:
			return written, os.ErrDeadlineExceeded
		default:
		}
		if s.sent >= s.limit || c.sent >= c.connMax || c.blocked() {
			if err := c.wait(timeout); err != nil {
				return written, err
			}
			continue
		}
		n := len(b)
		if n > c.budget-64 {
			n = c.budget - 64
		}
		if left := s.limit - s.sent; uint64(n) > left {
			n = int(left)
		}
		if left := c.connMax - c.sent; uint64(n) > left {
			n = int(left)
		}
		if err := c.send(streamFrame{kind: frameData, id: s.id, offset: s.sent, data: b[:n]}); err != nil {
			return written, err
		}
		s.sent += uint64(n)
		c.sent += uint64(n)
		written += n
		b = b[n:]
	}
}

func (s *stream) closeWriteLocked() error {
	if s.err != nil {
		return s.err
	}
	if s.writeClosed {
		return nil
	}
	s.writeClosed = true
	s.c.notify()
	return s.c.send(streamFrame{kind: frameData, id: s.id, offset: s.sent, fin: true})
}

func (s *stream) CloseWrite() error {
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	return s.closeWriteLocked()
}

func (s *stream) dropLocked(err error) {
	if s.err != nil {
		return
	}
	s.err = err
	delete(s.c.flows, s.id)
	if s.udp != nil {
		delete(s.udp.flows, s.dst)
	} else if !s.fin && s.c.lastID-s.id < 2*maxStreams {
		if s.c.retired == nil {
			s.c.retired = make(map[uint64]retiredStream)
		}
		s.c.retired[s.id] = retiredStream{s.highest, s.lastCredit + streamWindow}
	}
	s.c.consume(s.highest - s.read)
	s.input = bytes.Buffer{}
	s.pending = nil
	s.SetDeadline(time.Time{})
	s.c.notify()
}

func (s *stream) closeLocked() error {
	if s.err != nil {
		return nil
	}
	err := s.closeWriteLocked()
	s.dropLocked(net.ErrClosed)
	return err
}

func (s *stream) Close() error {
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	return s.closeLocked()
}

func (s *stream) LocalAddr() net.Addr  { return s.c.paths[0].LocalAddr() }
func (s *stream) RemoteAddr() net.Addr { return s.c.paths[0].RemoteAddr() }

func (s *stream) SetDeadline(t time.Time) error {
	s.readDeadline.Set(t)
	s.writeDeadline.Set(t)
	return nil
}
func (s *stream) SetReadDeadline(t time.Time) error  { s.readDeadline.Set(t); return nil }
func (s *stream) SetWriteDeadline(t time.Time) error { s.writeDeadline.Set(t); return nil }
