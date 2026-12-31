package tsubasa

import "encoding/binary"

// STREAM packets start with an optional unnumbered report. Only the numbered
// part (including its packet number and stripe membership) is protected by FEC.
// The stream layer uses little-endian base-128 integers, including on QUIC.
const (
	streamReport     = 0x00
	streamData       = 0x01
	streamCredit     = 0x03
	streamReset      = 0x04
	streamOpen       = 0x05
	streamPing       = 0x06
	streamRepair     = 0x07
	streamAckRate    = 0x09
	streamDatagram   = 0x0a
	streamMember     = 0x0b
	streamTally      = 0x0d
	streamWindows    = 0x0e
	streamGone       = 0x0f
	streamFastMember = 0x10
	streamFastRepair = 0x11
	streamAgain      = 0x12
	streamPaths      = 0x13
	streamFullRepair = 0x14
	streamCopy       = 0x15
	streamLast       = 0x18
	streamLastRepair = 0x1c

	streamFIN        = 0x01  // DATA and LAST
	repairWhole      = 0x01  // LAST_REPAIR and the low bit of the FAST_REPAIR count
	lastBrief        = 0x02  // LAST and LAST_REPAIR
	lastTrailerSize  = 1 + 2 // stripe index and offset
	streamAgainScale = 1000  // per mille

	maxStreamFrames  = 1024
	maxStripeSize    = 256
	maxStripeSpan    = 1024
	maxReportStripes = 400

	streamDataPrefixSize = 1 + 1 // type and flags
	streamFrameOverhead  = streamDataPrefixSize + 3*binary.MaxVarintLen64
	memberRoom           = 1 + 2 + 3         // type, index and stripe offset
	copyRoom             = 4                 // report prefix and at least one COPY
	lastRepairHeaderSize = 1 + 3 + 2 + 1 + 2 // type, back, span, count, index

	// Maximum encoded lengths of type, first packet, span, count, seed and symbol length.
	repairHeader = 1 + binary.MaxVarintLen64 + 2 + 2 + 4 + binary.MaxVarintLen16
)

type streamFrame struct {
	kind   byte
	code   byte
	seq    uint64
	id     uint64
	offset uint64
	data   []byte
	fin    bool
}

type stripeStatus struct {
	first   uint64
	packets int
	repairs int
	whole   bool
}

type tally struct {
	largest  uint64
	settled  uint64
	next     uint64
	stripes  []stripeStatus
	paths    *[maxPaths]uint64
	more     bool
	again    float64
	hasAgain bool
}

type streamParity struct {
	repair
	first uint64
	span  uint64
	count int
	whole bool
	brief bool
}

type streamPacket struct {
	path   byte
	brief  bool
	buffer *packetBuffer
	ack    *tally
	gone   bool
	copied bool
	body   []byte
	number uint64
	base   uint64
	frames []streamFrame
	first  uint64
	index  int
	parity *streamParity
}

func readTally(r *cursor) *tally {
	top := r.varint()
	late, gap := r.varint(), r.varint()
	flags := r.varint()
	n := flags >> 1
	if top >= numberLimit || late > top+1 || gap > top+1 || n > maxReportStripes || n > uint64(len(r.b)/2) {
		r.bad = true
		return nil
	}
	t := &tally{largest: top, settled: top + 1 - late, next: top + 1 - gap, more: flags&1 != 0}
	for i := uint64(0); i < n && !r.bad; i++ {
		delta := r.varint()
		first := top - delta
		if i > 0 {
			prev := t.stripes[i-1].first
			if delta == 0 || delta > top-prev {
				r.bad = true
				return nil
			}
			first = prev + delta
		}
		status := stripeStatus{first: first}
		if held := r.varint(); held == 0 {
			status.whole = true
		} else {
			repairs := r.varint()
			if held > maxStripeSize+1 || repairs > maxStripeSize*4 {
				r.bad = true
			}
			status.packets, status.repairs = int(held-1), int(repairs)
		}
		if first == 0 || first > top {
			r.bad = true
		}
		t.stripes = append(t.stripes, status)
	}
	return t
}

func (p *streamPacket) reports(b []byte) bool {
	r := cursor{b: b}
	for len(r.b) != 0 && !r.bad {
		switch r.u8() {
		case streamTally:
			p.ack = readTally(&r)
		case streamGone:
			p.gone = true
		case streamAgain:
			v := r.varint()
			if p.ack != nil {
				p.ack.again = float64(min(v, streamAgainScale)) / streamAgainScale
				p.ack.hasAgain = true
			}
		case streamPaths:
			n := r.varint()
			if n > maxPaths || p.ack == nil {
				return false
			}
			p.ack.paths = new([maxPaths]uint64)
			for ; n != 0; n-- {
				id, delta := r.u8(), r.varint()
				if id >= maxPaths || delta > p.ack.largest+1 {
					return false
				}
				p.ack.paths[id] = p.ack.largest + 1 - delta
			}
		case streamCopy:
			p.copied = true
		default:
			return false
		}
	}
	return !r.bad
}

func parseStreamPacket(b []byte) (p streamPacket, ok bool) {
	if len(b) == 0 {
		return p, false
	}
	r := cursor{b: b}
	if b[0] == streamReport {
		r.u8()
		if !p.reports(r.vector()) || r.bad {
			return p, false
		}
		if len(r.b) == 0 {
			return p, true
		}
	}
	p.body = r.b
	p.number = r.varint()
	behind := r.varint()
	if behind >= p.number || p.number >= numberLimit || len(r.b) == 0 {
		return p, false
	}
	p.base = p.number - behind
	for len(r.b) > 0 && !r.bad {
		kind := r.u8()
		f := streamFrame{kind: kind}
		switch kind {
		case streamData:
			f.fin = r.u8()&streamFIN != 0
			f.id, f.offset = r.varint(), r.varint()
			f.data = r.vector()
		case streamCredit, streamWindows:
			f.id, f.offset = r.varint(), r.varint()
		case streamReset:
			f.id = r.varint()
			f.code = r.u8()
		case streamOpen:
			f.id = r.varint()
			f.data = r.vector8()
		case streamDatagram:
			f.id = r.varint()
			f.data = r.vector()
		case streamPing:
			continue
		case streamAckRate:
			f.seq = r.varint()
			f.id, f.offset = r.varint(), r.varint()
		case streamMember, streamFastMember:
			p.brief = kind == streamFastMember
			index, back := r.varint(), r.varint()
			if index >= maxStripeSize || back >= maxStripeSpan || back >= p.number || len(r.b) != 0 {
				return p, false
			}
			p.first, p.index = p.number-back, int(index)
			continue
		case streamLast, streamLast | streamFIN,
			streamLast | lastBrief, streamLast | lastBrief | streamFIN:
			p.brief = kind&lastBrief != 0
			f.kind, f.fin = streamData, kind&streamFIN != 0
			f.id, f.offset = r.varint(), r.varint()
			f.data = r.take(len(r.b) - lastTrailerSize)
			p.index = int(r.u8())
			back := uint64(r.u16())
			if back >= p.number || back >= maxStripeSpan {
				return p, false
			}
			p.first = p.number - back
		case streamRepair, streamFastRepair, streamFullRepair,
			streamLastRepair, streamLastRepair | repairWhole,
			streamLastRepair | lastBrief, streamLastRepair | lastBrief | repairWhole:
			if p.parity != nil {
				return p, false
			}
			v := &streamParity{}
			if kind >= streamLastRepair {
				v.whole = kind&repairWhole != 0
				v.brief = kind&lastBrief != 0
				v.first = p.number - uint64(r.u24())
				v.span = uint64(r.u16())
				v.count = int(r.u8()) + 1
				v.seed = repairSeed(0, r.u16())
				v.data = r.take(len(r.b))
			} else {
				v.first, v.span = r.varint(), r.varint()
				count := r.varint()
				v.whole = kind == streamFullRepair
				if kind == streamFastRepair {
					v.brief = true
					v.whole, count = count&repairWhole != 0, count>>1
				}
				if count > maxStripeSize {
					return p, false
				}
				v.count = int(count)
				v.seed = r.u32()
				v.data = r.vector()
			}
			if v.count < 1 || v.first == 0 || v.first > p.number || v.span >= maxStripeSpan ||
				v.span+v.first >= p.number || uint64(v.count) > v.span+1 || len(v.data) < symbolLengthSize {
				return p, false
			}
			p.parity = v
			continue
		default:
			return p, false
		}
		if len(p.frames) >= maxStreamFrames {
			return p, false
		}
		p.frames = append(p.frames, f)
	}
	return p, !r.bad && (p.first == 0 || p.first >= p.base && uint64(p.index) <= p.number-p.first)
}

func reportPacketSize(body []byte) int {
	return 1 + varintSize(uint64(len(body))) + len(body)
}

func appendReport(dst, body []byte) []byte {
	dst = appendInts(append(dst, streamReport), uint64(len(body)))
	return append(dst, body...)
}
