//go:build !no_tsubasa

package tsubasa

import (
	"encoding/binary"
	"errors"
	"math"
)

const (
	frameData         = 1
	frameLimit        = 3
	frameReset        = 4
	frameOpen         = 5
	framePing         = 6
	frameRepair       = 7
	frameAckFrequency = 9
	frameDatagram     = 10
	frameMember       = 11
	frameTally        = 13
	frameWindows      = 14
	frameGone         = 15
)

type streamFrame struct {
	kind              byte
	id, offset, value uint64
	data              []byte
	fin               bool
	seed              uint32
	tally             *ackReport
}

type ackReport struct {
	largest, settled, next uint64
	more                   bool
	stripes                []stripeStatus
}

type stripeStatus struct {
	first            uint64
	whole            bool
	packets, repairs int
}

var errStreamPacket = errors.New("tsubasa: invalid stream packet")

// 读取失败后游标置 nil，后续读取保持失败。正常读到末尾时为非 nil 的空切片。
type frameCursor []byte

func (r *frameCursor) take(n uint64) []byte {
	if n > uint64(len(*r)) {
		*r = nil
		return nil
	}
	b := (*r)[:n:n]
	*r = (*r)[n:]
	return b
}

func (r *frameCursor) octet() byte {
	b := r.take(1)
	if b == nil {
		return 0
	}
	return b[0]
}

func (r *frameCursor) uv() uint64 {
	v, n := binary.Uvarint(*r)
	if n <= 0 {
		*r = nil
		return 0
	}
	*r = (*r)[n:]
	return v
}

// own 从包号开始，不含可选的报告前缀。own 和各帧的 data 都借用 p 的存储。
func parseStreamPacket(p []byte) (pn, back uint64, frames []streamFrame, own []byte, err error) {
	if len(p) == 0 {
		return 0, 0, nil, nil, errStreamPacket
	}
	r := frameCursor(p)
	if p[0] == 0 {
		r = r[1:]
		report := frameCursor(r.take(r.uv()))
		if len(report) == 0 {
			return 0, 0, nil, nil, errStreamPacket
		}
		frames, err = report.frames(nil, true)
		if err != nil || len(r) == 0 {
			return
		}
	}
	own = r
	pn, back = r.uv(), r.uv()
	if r == nil || pn == 0 || back > pn {
		return 0, 0, nil, nil, errStreamPacket
	}
	frames, err = r.frames(frames, false)
	return
}

func (r frameCursor) frames(dst []streamFrame, report bool) ([]streamFrame, error) {
	for len(r) != 0 {
		f := streamFrame{kind: r.octet()}
		if report != (f.kind == frameTally || f.kind == frameGone) {
			return nil, errStreamPacket
		}
		switch f.kind {
		case frameData:
			flags := r.octet()
			if flags > 1 {
				return nil, errStreamPacket
			}
			f.fin = flags == 1
			f.id, f.offset = r.uv(), r.uv()
			f.data = r.take(r.uv())
			if uint64(len(f.data)) > math.MaxUint64-f.offset {
				return nil, errStreamPacket
			}
		case frameLimit, frameWindows:
			f.id, f.value = r.uv(), r.uv()
		case frameReset:
			f.id, f.value = r.uv(), uint64(r.octet())
		case frameOpen:
			f.id = r.uv()
			f.data = r.take(uint64(r.octet()))
		case framePing, frameGone:
		case frameRepair:
			f.id, f.offset, f.value = r.uv(), r.uv(), r.uv()
			seed := r.take(4)
			if seed == nil {
				return nil, errStreamPacket
			}
			f.seed = binary.BigEndian.Uint32(seed)
			f.data = r.take(r.uv())
		case frameAckFrequency:
			f.id, f.value, f.offset = r.uv(), r.uv(), r.uv()
		case frameDatagram:
			f.id = r.uv()
			f.data = r.take(r.uv())
		case frameMember:
			f.id, f.offset = r.uv(), r.uv()
		case frameTally:
			f.tally = r.tally()
			if f.tally == nil {
				return nil, errStreamPacket
			}
		default:
			return nil, errStreamPacket
		}
		if r == nil {
			return nil, errStreamPacket
		}
		dst = append(dst, f)
	}
	return dst, nil
}

func (r *frameCursor) tally() *ackReport {
	largest, settledBack, nextBack, flags := r.uv(), r.uv(), r.uv(), r.uv()
	count := flags >> 1
	if largest == math.MaxUint64 || settledBack > largest+1 || nextBack > largest+1 ||
		count > 32 || count*2 > uint64(len(*r)) {
		return nil
	}
	a := &ackReport{
		largest: largest,
		settled: largest + 1 - settledBack,
		next:    largest + 1 - nextBack,
		more:    flags&1 != 0,
	}
	if count != 0 {
		a.stripes = make([]stripeStatus, count)
	}
	// 第一个条带相对 largest 向前，后续条带相对前一个条带向后。
	var first uint64
	for i := range a.stripes {
		delta := r.uv()
		if i == 0 {
			if delta >= largest {
				return nil
			}
			first = largest - delta
		} else {
			if delta == 0 || delta > largest-first {
				return nil
			}
			first += delta
		}
		status := r.uv()
		s := stripeStatus{first: first, whole: status == 0}
		if !s.whole {
			repairs := r.uv()
			if status > 257 || repairs > 1024 {
				return nil
			}
			s.packets, s.repairs = int(status-1), int(repairs)
		}
		a.stripes[i] = s
	}
	return a
}

func appendFrameInts(dst []byte, values ...uint64) []byte {
	for _, v := range values {
		dst = binary.AppendUvarint(dst, v)
	}
	return dst
}

func appendStreamFrame(dst []byte, f streamFrame) []byte {
	dst = append(dst, f.kind)
	switch f.kind {
	case frameData:
		var flags byte
		if f.fin {
			flags = 1
		}
		dst = append(dst, flags)
		dst = appendFrameInts(dst, f.id, f.offset, uint64(len(f.data)))
		dst = append(dst, f.data...)
	case frameLimit, frameWindows:
		dst = appendFrameInts(dst, f.id, f.value)
	case frameReset:
		dst = binary.AppendUvarint(dst, f.id)
		dst = append(dst, byte(f.value))
	case frameOpen:
		dst = binary.AppendUvarint(dst, f.id)
		dst = append(dst, byte(len(f.data)))
		dst = append(dst, f.data...)
	case framePing, frameGone:
	case frameRepair:
		dst = appendFrameInts(dst, f.id, f.offset, f.value)
		dst = binary.BigEndian.AppendUint32(dst, f.seed)
		dst = binary.AppendUvarint(dst, uint64(len(f.data)))
		dst = append(dst, f.data...)
	case frameAckFrequency:
		dst = appendFrameInts(dst, f.id, f.value, f.offset)
	case frameDatagram:
		dst = appendFrameInts(dst, f.id, uint64(len(f.data)))
		dst = append(dst, f.data...)
	case frameMember:
		dst = appendFrameInts(dst, f.id, f.offset)
	case frameTally:
		a := f.tally
		flags := uint64(len(a.stripes)) << 1
		if a.more {
			flags |= 1
		}
		dst = appendFrameInts(dst, a.largest, a.largest+1-a.settled, a.largest+1-a.next, flags)
		var prev uint64
		for i, s := range a.stripes {
			delta := s.first - prev
			if i == 0 {
				delta = a.largest - s.first
			}
			prev = s.first
			dst = binary.AppendUvarint(dst, delta)
			if s.whole {
				dst = append(dst, 0)
			} else {
				dst = appendFrameInts(dst, uint64(s.packets+1), uint64(s.repairs))
			}
		}
	}
	return dst
}
