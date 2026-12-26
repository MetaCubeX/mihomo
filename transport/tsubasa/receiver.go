//go:build !no_tsubasa

package tsubasa

import (
	"bytes"
	"math"
	"sort"
)

const (
	receiveWindow  = 1 << 16
	receiveStripes = 512
	receiveBytes   = 8 << 20
)

type receiver struct {
	largest, floor, next uint64
	seen                 map[uint64]bool  // 仅保留第一个缺口之后的包号
	stripes              []*receiveStripe // 按 first 升序
	buffered             int
}

type receiveStripe struct {
	stripeStatus
	last, maxPN uint64
	k, width    int
	members     map[int][]byte
	codes       map[uint32][]byte
	buffered    int
	work        int64
}

func (r *receiver) report() *ackReport {
	a := &ackReport{largest: r.largest, settled: r.largest + 1, next: r.next}
	if a.next == 0 {
		a.next = 1
	}
	n := len(r.stripes)
	if n > 32 {
		n, a.more = 32, true
	}
	a.stripes = make([]stripeStatus, n)
	for i := range a.stripes {
		a.stripes[i] = r.stripes[i].stripeStatus
	}
	return a
}

// next 用于去重；即使收齐，仍要汇报条带，直到发送方推进 floor。
func (r *receiver) record(pn, back uint64) {
	if pn > r.largest {
		r.largest = pn
	}
	if floor := pn - back; floor > r.floor {
		r.floor = floor
		for len(r.stripes) != 0 && r.stripes[0].first < floor {
			r.buffered -= r.stripes[0].buffered
			r.stripes[0] = nil
			r.stripes = r.stripes[1:]
		}
	}
	r.seen[pn] = true
	for r.next < r.floor || r.seen[r.next] {
		delete(r.seen, r.next)
		r.next++
	}
}

func (r *receiver) accept(pn, back uint64, frames []streamFrame, own []byte, deliver func(streamFrame)) error {
	if r.next == 0 {
		r.next, r.floor = 1, 1
		r.seen = make(map[uint64]bool)
	}
	if pn == 0 || pn == math.MaxUint64 || back > pn {
		return errStreamPacket
	}
	if pn < r.next || r.seen[pn] {
		return nil
	}
	if pn-r.next >= receiveWindow {
		return errStreamPacket
	}
	r.record(pn, back)
	member := false
	for _, f := range frames {
		first := f.id
		switch f.kind {
		case frameMember:
			if member || f.offset >= pn || f.offset > 1023 || f.id >= 256 || len(own) == 0 || len(own) > 2*0xffff {
				return errStreamPacket
			}
			member, first = true, pn-f.offset
		case frameRepair:
			if first == 0 || first > pn || f.offset > 1023 || f.offset > pn-first ||
				f.value == 0 || f.value > 256 || f.value > f.offset+1 || len(f.data) < 2 || len(f.data) > 0xffff+2 {
				return errStreamPacket
			}
		default:
			continue
		}
		if first < r.floor {
			continue
		}
		i := sort.Search(len(r.stripes), func(i int) bool { return r.stripes[i].first >= first })
		if i == len(r.stripes) || r.stripes[i].first != first {
			if len(r.stripes) >= receiveStripes {
				return errStreamPacket
			}
			r.stripes = append(r.stripes, nil)
			copy(r.stripes[i+1:], r.stripes[i:])
			r.stripes[i] = &receiveStripe{stripeStatus: stripeStatus{first: first}}
		}
		s := r.stripes[i]
		if !s.whole {
			if err := r.add(s, pn, f, own, deliver); err != nil {
				return err
			}
		}
	}
	deliverFrames(frames, deliver)
	return nil
}

func deliverFrames(frames []streamFrame, deliver func(streamFrame)) {
	for _, f := range frames {
		if f.kind != frameMember && f.kind != frameRepair {
			deliver(f)
		}
	}
}

func (r *receiver) add(s *receiveStripe, pn uint64, f streamFrame, own []byte, deliver func(streamFrame)) error {
	size := len(own)
	if f.kind == frameRepair {
		size = len(f.data)
	}
	if size > receiveBytes-r.buffered {
		return errStreamPacket
	}
	if f.kind == frameMember {
		i := int(f.id)
		if s.members[i] != nil || (s.k != 0 && (i >= s.k || pn > s.last || (size+1)/2+2 > s.width)) {
			return errStreamPacket
		}
		if s.members == nil {
			s.members = make(map[int][]byte)
		}
		if pn > s.maxPN {
			s.maxPN = pn
		}
		s.members[i] = own
		s.packets++
	} else {
		if s.k == 0 {
			s.k, s.last, s.width = int(f.value), s.first+f.offset, size
			if s.maxPN > s.last {
				return errStreamPacket
			}
			for i, p := range s.members {
				if i >= s.k || (len(p)+1)/2+2 > size {
					return errStreamPacket
				}
			}
			s.codes = make(map[uint32][]byte)
		} else if int(f.value) != s.k || s.first+f.offset != s.last || size != s.width {
			return errStreamPacket
		}
		if old := s.codes[f.seed]; old != nil {
			if !bytes.Equal(old, f.data) {
				return errStreamPacket
			}
			return nil
		}
		if s.repairs >= 1024 {
			return errStreamPacket
		}
		s.codes[f.seed] = bytes.Clone(f.data)
		s.repairs++
	}
	s.buffered += size
	r.buffered += size
	if s.k == 0 || s.repairs < 2*(s.k-s.packets) {
		return nil
	}
	if s.packets != s.k {
		// 相关方程可能反复触发消元，按每个条带的矩阵尺寸限制累计工作量。
		work := int64(s.repairs) * int64(2*s.k) * int64(s.width+2*(s.k-s.packets))
		if s.work+work > 512<<20 {
			return nil
		}
		s.work += work
		ok, err := r.recover(s, deliver)
		if !ok {
			return err
		}
	}
	s.whole, s.packets = true, s.k
	r.buffered -= s.buffered
	s.buffered, s.members, s.codes = 0, nil, nil
	return nil
}

func (r *receiver) recover(s *receiveStripe, deliver func(streamFrame)) (bool, error) {
	sources := make([][]byte, 2*s.k)
	for i, raw := range s.members {
		mid := (len(raw) + 1) / 2
		sources[2*i], sources[2*i+1] = raw[:mid], raw[mid:]
	}
	if !streamFEC.recoverSources(sources, s.codes) {
		return false, nil
	}
	for i := 0; i < s.k; i++ {
		if s.members[i] != nil {
			continue
		}
		left, right := sources[2*i], sources[2*i+1]
		if len(left) < len(right) || len(left) > len(right)+1 {
			return false, errStreamPacket
		}
		raw := append(left, right...)
		pn, back, frames, own, err := parseStreamPacket(raw)
		if err != nil || len(own) != len(raw) || pn < s.first || pn > s.last || pn-back > s.first {
			return false, errStreamPacket
		}
		// 重建的 own 不带报告，也不能再发起递归修复。
		member := false
		for _, f := range frames {
			if f.kind == frameRepair {
				return false, errStreamPacket
			}
			if f.kind == frameMember {
				if member || f.id != uint64(i) || f.offset != pn-s.first {
					return false, errStreamPacket
				}
				member = true
			}
		}
		if !member || pn < r.next || r.seen[pn] {
			return false, errStreamPacket
		}
		r.record(pn, back)
		deliverFrames(frames, deliver)
	}
	return true, nil
}
