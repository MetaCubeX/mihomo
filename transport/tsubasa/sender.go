//go:build !no_tsubasa

package tsubasa

import (
	"errors"
	"math"
	"time"
)

const (
	sendWindow     = 512
	controlReserve = maxStreams
	retryBatch     = 16
	stripeSize     = 8
	stripeWait     = 10 * time.Millisecond
)

var errSendWindow = errors.New("tsubasa: send window exhausted")

type sentPacket struct {
	pn      uint64
	own     []byte
	sent    time.Time
	retries int
}

type sender struct {
	next, acked, settled, recovery uint64
	pending                        []sentPacket
	window, credit                 int
	rtt, jitter, rto               time.Duration
	cursor                         int

	first   uint64
	started time.Time
	sources [][]byte
}

func (s *sender) init() {
	*s = sender{next: 1, acked: 1, window: 32, rto: 300 * time.Millisecond}
}

func (s *sender) path(n int) byte {
	if n <= 1 {
		return 0
	}
	i := s.cursor % n
	s.cursor = (i + 1) % n
	return byte(i)
}

// 未刷出的条带可能包含已确认的包。两份修复都发出前仍需对端保留这些源。
func (s *sender) floor() uint64 {
	pn := s.next
	if len(s.pending) != 0 {
		pn = s.pending[0].pn
	}
	if s.first != 0 && s.first < pn {
		pn = s.first
	}
	return pn
}

func (s *sender) full() bool {
	return len(s.pending) >= s.window || s.next-s.floor() >= 4096
}

func (s *sender) ack(t *ackReport, now time.Time) bool {
	if t == nil || t.next < s.acked || t.next > t.largest+1 || t.largest >= s.next {
		return false
	}
	// 累计确认不动时，settled 仍能表明缺口后有更新的包已越过重排等待期。
	if t.settled > s.settled && t.settled <= t.largest+1 {
		s.settled = t.settled
	}
	if t.next == s.acked {
		return false
	}
	s.acked = t.next
	n := 0
	for n < len(s.pending) && s.pending[n].pn < t.next {
		n++
	}
	if n == 0 {
		return true
	}

	// 重传后的累计确认无法区分原包和重传包，不用来测量往返时间。
	last := s.pending[n-1]
	if s.pending[0].retries == 0 && last.retries == 0 && last.pn+1 == t.next {
		if sample := now.Sub(last.sent); sample > 0 {
			s.sampleRTT(sample)
		}
	}
	if last.pn > s.recovery && s.window < sendWindow {
		if s.recovery == 0 {
			s.window += n
			if s.window > sendWindow {
				s.window = sendWindow
			}
		} else {
			s.credit += n
			if s.credit >= s.window {
				s.credit -= s.window
				s.window++
			}
		}
	}
	for i := 0; i < n; i++ {
		s.pending[i] = sentPacket{}
	}
	s.pending = s.pending[n:]
	return true
}

func (s *sender) sampleRTT(sample time.Duration) {
	if s.rtt == 0 {
		s.rtt, s.jitter = sample, sample/2
	} else {
		s.jitter = (3*s.jitter + (s.rtt - sample).Abs()) / 4
		s.rtt = (7*s.rtt + sample) / 8
	}
	s.rto = s.rtt + 4*s.jitter
	if s.rto < 100*time.Millisecond {
		s.rto = 100 * time.Millisecond
	}
	if s.rto > 3*time.Second {
		s.rto = 3 * time.Second
	}
}

func (c *Client) send(f streamFrame) error {
	if c.err != nil {
		return c.err
	}
	err := c.sender.queue(f, c.fec, c.budget, time.Now(), c.emit)
	if err != nil {
		c.fail(err)
	}
	return err
}

func (s *sender) queue(f streamFrame, fec bool, budget int, now time.Time, emit func([]byte) error) error {
	// 拥塞时仍允许存量流关闭或更新额度。携带数据的 FIN 也遵守普通写窗口。
	if s.full() {
		switch f.kind {
		case framePing, frameLimit, frameReset, frameWindows, frameAckFrequency:
		case frameData:
			if !f.fin || len(f.data) != 0 {
				return errSendWindow
			}
		default:
			return errSendWindow
		}
	}
	if len(s.pending) >= sendWindow+controlReserve || s.next-s.floor() >= 1<<15 || s.next >= math.MaxUint64-16 {
		return errSendWindow
	}
	if len(f.data) > budget {
		return errStreamPacket
	}
	pn := s.next
	own := appendFrameInts(make([]byte, 0, len(f.data)+48), pn, pn-s.floor())
	if fec {
		if s.first == 0 {
			s.first, s.started = pn, now
		}
		own = appendStreamFrame(own, streamFrame{kind: frameMember, id: uint64(len(s.sources) / 2), offset: pn - s.first})
	}
	own = appendStreamFrame(own, f)
	if len(own) > budget {
		return errStreamPacket
	}
	if err := emit(own); err != nil {
		return err
	}
	s.next++
	if f.kind != frameDatagram {
		s.pending = append(s.pending, sentPacket{pn: pn, own: own, sent: now})
	}
	if fec {
		mid := (len(own) + 1) / 2
		s.sources = append(s.sources, own[:mid], own[mid:])
		if len(s.sources) == 2*stripeSize {
			return s.flush(emit)
		}
	}
	return nil
}

func (s *sender) flush(emit func([]byte) error) error {
	// 种子 0、1 在八个相邻源对上均线性独立，可恢复任一完整成员。
	f := streamFrame{kind: frameRepair, id: s.first, offset: s.next - 1 - s.first, value: uint64(len(s.sources) / 2)}
	for f.seed = 0; f.seed < 2; f.seed++ {
		f.data = streamFEC.encodeRepair(s.sources, f.seed)
		own := appendFrameInts(nil, s.next, s.next-s.floor())
		if err := emit(appendStreamFrame(own, f)); err != nil {
			return err
		}
		s.next++
	}
	s.sources, s.first = nil, 0
	return nil
}

func (c *Client) retry(now time.Time) bool {
	if c.err != nil {
		return false
	}
	ok, err := c.sender.tick(now, c.emit)
	if err != nil {
		c.fail(err)
	}
	return ok
}

func (s *sender) due(p *sentPacket, now time.Time) bool {
	wait := s.rto << p.retries
	if p.retries == 0 && s.settled > p.pn+3 {
		// 缺口后至少三包已过重排期，首次重传可缩短等待，仍为乱序留出时间。
		if early := s.rtt + 2*s.jitter + 20*time.Millisecond; early < wait {
			wait = early
		}
	}
	if wait > 3*time.Second {
		wait = 3 * time.Second
	}
	return now.Sub(p.sent) >= wait
}

func (s *sender) tick(now time.Time, emit func([]byte) error) (bool, error) {
	if s.first != 0 && now.Sub(s.started) >= stripeWait {
		if err := s.flush(emit); err != nil {
			return false, err
		}
	}
	if len(s.pending) == 0 {
		return true, nil
	}
	head := &s.pending[0]
	if !s.due(head, now) {
		return true, nil
	}
	if head.retries >= 8 {
		return false, nil
	}
	if head.pn > s.recovery {
		s.recovery, s.credit = s.next-1, 0
		s.window /= 2
		if s.window < 8 {
			s.window = 8
		}
	}
	// 仅在最早缺口附近补发超时候选。累计 ACK 不前进时不向后扫描，
	// 已补发的候选只有成为队首后才能再次重传。
	n := len(s.pending)
	if n > retryBatch {
		n = retryBatch
	}
	if s.acked < head.pn {
		n = 1
	}
	for i := 0; i < n; i++ {
		p := &s.pending[i]
		if i != 0 && (p.retries != 0 || !s.due(p, now)) {
			continue
		}
		if err := emit(p.own); err != nil {
			return false, err
		}
		p.sent, p.retries = now, p.retries+1
	}
	// 前面的数据报或修复包可能已丢。重发的 own 不能改，用新包通告最新下界。
	if s.acked < head.pn && s.first == 0 {
		probe := appendFrameInts(nil, s.next, s.next-head.pn)
		if err := emit(append(probe, framePing)); err != nil {
			return false, err
		}
		s.next++
	}
	return true, nil
}
