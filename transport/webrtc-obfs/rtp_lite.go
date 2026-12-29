package webrtcobfs

import (
	"crypto/rand"
	"encoding/binary"
	"sync/atomic"
	"time"
)

const (
	rtpHeaderLen         = 12
	rtpFlagExtension     = 0x10
	rtpFlagPadding       = 0x20
	rtpExtProfileOneByte = 0xBEDE

	PayloadTypeVP8Video = 96
	PayloadTypeOpus     = 111

	opusTOCByte          = 0x78
	opusKeepaliveTOCByte = 0xF8
	vp8DescriptorByte    = 0x90
	vp8ContinuationByte  = 0x80
	vp8DataXByte         = 0x80
	vp8KeepaliveXByte    = 0xA0

	audioFrameDurationNs int64  = 20_000_000
	videoFrameDurationNs int64  = 33_333_333
	ntpUnixEpochOffset   uint64 = 2208988800
)

type rtpState struct {
	videoSSRC    uint32
	audioSSRC    uint32
	videoExtSeq  uint64
	audioExtSeq  uint64
	videoTS      uint32
	audioTS      uint32
	transportCC  uint32
	fragSeq      uint32
	lastAudioNs  int64
	lastVideoNs  int64
	frameID      uint32
	fragReasm    rtpFragReassembler
}

func (m *rtpState) init() {
	var b [24]byte
	_, _ = rand.Read(b[:])
	atomic.StoreUint32(&m.videoSSRC, binary.BigEndian.Uint32(b[0:4]))
	atomic.StoreUint32(&m.audioSSRC, binary.BigEndian.Uint32(b[4:8]))
	atomic.StoreUint64(&m.videoExtSeq, uint64(binary.BigEndian.Uint16(b[8:10])&0x7FFF))
	atomic.StoreUint64(&m.audioExtSeq, uint64(binary.BigEndian.Uint16(b[10:12])&0x7FFF))
	atomic.StoreUint32(&m.videoTS, binary.BigEndian.Uint32(b[12:16]))
	atomic.StoreUint32(&m.audioTS, binary.BigEndian.Uint32(b[16:20]))
	atomic.StoreUint32(&m.transportCC, 0)
	atomic.StoreUint32(&m.frameID, 0)
}

func nextSeqROC(counter *uint64) (roc uint32, seq uint16) {
	v := atomic.AddUint64(counter, 1)
	return uint32(v >> 16), uint16(v)
}

func absSendTime24(t time.Time) uint32 {
	sec := uint64(t.Unix()) + ntpUnixEpochOffset
	frac := (uint64(t.Nanosecond()) << 18) / 1_000_000_000
	return uint32(((sec & 0x3F) << 18) | (frac & 0x3FFFF))
}

func wrapRTP(out, payload []byte, m *rtpState, now time.Time, forceAudio, sameTS bool, fragMeta *[2]byte, tx *srtpContext) int {
	if tx == nil || tx.cipher == nil || len(payload) > len(out)-64 {
		return 0
	}
	nowNs := now.UnixNano()
	tcc := uint16(atomic.AddUint32(&m.transportCC, 1))
	lastAudio := atomic.LoadInt64(&m.lastAudioNs)
	useAudio := forceAudio || (fragMeta == nil && len(payload) > 0 && len(payload) < 250 && (lastAudio == 0 || nowNs-lastAudio >= int64(18*time.Millisecond)))

	out[0] = 0x80 | rtpFlagExtension

	if !useAudio {
		roc, seq := nextSeqROC(&m.videoExtSeq)
		ssrc := atomic.LoadUint32(&m.videoSSRC)
		var ts uint32
		if sameTS {
			ts = atomic.LoadUint32(&m.videoTS)
		} else {
			ts = atomic.AddUint32(&m.videoTS, 3000)
			atomic.StoreInt64(&m.lastVideoNs, nowNs)
		}
		out[1] = PayloadTypeVP8Video
		binary.BigEndian.PutUint16(out[2:4], seq)
		binary.BigEndian.PutUint32(out[4:8], ts)
		binary.BigEndian.PutUint32(out[8:12], ssrc)

		binary.BigEndian.PutUint16(out[12:14], rtpExtProfileOneByte)
		binary.BigEndian.PutUint16(out[14:16], 3)
		out[16] = 0x21
		binary.BigEndian.PutUint16(out[17:19], tcc)
		absTS := absSendTime24(now)
		out[19] = 0x32
		out[20] = byte(absTS >> 16)
		out[21] = byte(absTS >> 8)
		out[22] = byte(absTS)
		out[23] = 0x40
		out[24] = '1'
		out[25], out[26], out[27] = 0, 0, 0

		hdrLen := 28
		if sameTS {
			out[28] = vp8ContinuationByte
		} else {
			out[28] = vp8DescriptorByte
		}
		fid := uint8(atomic.AddUint32(&m.frameID, 1))
		out[30] = fid

		var total int
		if len(payload) == 0 {
			out[29] = vp8KeepaliveXByte
			out[31] = 0
			total = hdrLen + 4 + 48
		} else if fragMeta != nil {
			out[29] = vp8FragXByte
			out[31] = fragMeta[0]
			out[32] = fragMeta[1]
			copy(out[hdrLen+3+rtpFragHeaderLen:], payload)
			total = hdrLen + 3 + rtpFragHeaderLen + len(payload)
		} else {
			out[29] = vp8DataXByte
			copy(out[hdrLen+3:], payload)
			total = hdrLen + 3 + len(payload)
		}
		sealed := tx.cipher.encrypt(out[hdrLen:hdrLen], out[hdrLen:total], out[:hdrLen], ssrc, roc, seq)
		return hdrLen + len(sealed)
	}

	roc, seq := nextSeqROC(&m.audioExtSeq)
	ssrc := atomic.LoadUint32(&m.audioSSRC)
	ts := atomic.AddUint32(&m.audioTS, 960)
	atomic.StoreInt64(&m.lastAudioNs, nowNs)

	out[1] = PayloadTypeOpus
	binary.BigEndian.PutUint16(out[2:4], seq)
	binary.BigEndian.PutUint32(out[4:8], ts)
	binary.BigEndian.PutUint32(out[8:12], ssrc)

	binary.BigEndian.PutUint16(out[12:14], rtpExtProfileOneByte)
	binary.BigEndian.PutUint16(out[14:16], 2)
	out[16] = 0x10
	out[17] = 0x95 // organic speech level
	out[18] = 0x21
	binary.BigEndian.PutUint16(out[19:21], tcc)
	out[21] = 0x40
	out[22] = '0'
	out[23] = 0

	hdrLen := 24
	var total int
	if len(payload) == 0 {
		out[24] = opusKeepaliveTOCByte
		total = hdrLen + 1 + 16
	} else {
		out[24] = opusTOCByte
		copy(out[hdrLen+1:], payload)
		total = hdrLen + 1 + len(payload)
	}
	sealed := tx.cipher.encrypt(out[hdrLen:hdrLen], out[hdrLen:total], out[:hdrLen], ssrc, roc, seq)
	return hdrLen + len(sealed)
}

func unwrapRTP(dst, raw []byte, rx *srtpContext, frag *rtpFragReassembler, nowNs int64) (int, bool) {
	if rx == nil || len(raw) < rtpHeaderLen {
		return 0, false
	}
	fb := raw[0]
	pt := raw[1] & 0x7F
	seq := binary.BigEndian.Uint16(raw[2:4])
	ssrc := binary.BigEndian.Uint32(raw[8:12])

	extLen := 0
	if (fb&rtpFlagExtension) != 0 && len(raw) >= rtpHeaderLen+4 {
		if binary.BigEndian.Uint16(raw[rtpHeaderLen:rtpHeaderLen+2]) == rtpExtProfileOneByte {
			extWords := int(binary.BigEndian.Uint16(raw[rtpHeaderLen+2 : rtpHeaderLen+4]))
			extLen = 4 + extWords*4
		}
	}
	pStart := rtpHeaderLen + extLen
	if len(raw) <= pStart+srtpTagLen {
		return 0, false
	}
	dec, err := rx.decryptRTP(dst[:0], raw[pStart:], raw[:pStart], ssrc, seq)
	if err != nil {
		return 0, false
	}
	start, end := 0, len(dec)
	if (fb & rtpFlagPadding) != 0 {
		if end <= 0 {
			return 0, true
		}
		pad := int(dec[end-1])
		if pad > 0 && pad <= end {
			end -= pad
		}
	}
	if pt == PayloadTypeOpus && end > start {
		if dec[start] == opusKeepaliveTOCByte {
			return 0, true
		}
		if dec[start] == opusTOCByte {
			start++
		}
	} else if pt == PayloadTypeVP8Video && end >= start+3 && (dec[start]&0xEF) == vp8ContinuationByte {
		if dec[start+1] == vp8KeepaliveXByte {
			return 0, true
		}
		if dec[start+1] == vp8FragXByte {
			if frag == nil || end < start+3+rtpFragHeaderLen {
				return 0, true
			}
			fid := dec[start+3]
			meta := dec[start+4]
			n, ready := frag.push(dst, fid, meta>>4, meta&0x0F, dec[start+3+rtpFragHeaderLen:end], nowNs)
			if !ready {
				return 0, true
			}
			return n, true
		}
		start += 3
	}
	if end > start {
		copy(dst, dec[start:end])
		return end - start, true
	}
	return 0, true
}
