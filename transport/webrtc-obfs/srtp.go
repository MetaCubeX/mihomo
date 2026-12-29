package webrtcobfs

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"sync"
)

const (
	srtpTagLen           = 16
	srtpReplayWords      = 2
	srtpReplayWindowSize = srtpReplayWords * 64 // 128 packets
	maxTrackedSRTPSSRCs  = 16
)

var (
	errSRTPReplay   = errors.New("webrtcobfs: srtp replay rejected")
	errSRTPShort    = errors.New("webrtcobfs: srtp packet too short")
	errSRTPNotReady = errors.New("webrtcobfs: dtls-srtp session keys not established")
)

type srtpGCMCipher struct {
	aead cipher.AEAD
	salt [12]byte
}

func newSRTPGCMCipher(masterKey, masterSalt []byte) (*srtpGCMCipher, error) {
	if len(masterKey) != 16 || len(masterSalt) != 12 {
		return nil, errors.New("webrtcobfs: invalid srtp aes-128-gcm key/salt length")
	}
	block, err := aes.NewCipher(masterKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	sc := &srtpGCMCipher{aead: aead}
	copy(sc.salt[:], masterSalt)
	return sc, nil
}

// computeNonce follows RFC 7714 Section 8.1:
// 00 00 || SSRC (2..5) || ROC (6..9) || SEQ (10..11) XOR masterSalt.
func (sc *srtpGCMCipher) computeNonce(ssrc, roc uint32, seq uint16) [12]byte {
	n := sc.salt
	n[2] ^= byte(ssrc >> 24)
	n[3] ^= byte(ssrc >> 16)
	n[4] ^= byte(ssrc >> 8)
	n[5] ^= byte(ssrc)
	n[6] ^= byte(roc >> 24)
	n[7] ^= byte(roc >> 16)
	n[8] ^= byte(roc >> 8)
	n[9] ^= byte(roc)
	n[10] ^= byte(seq >> 8)
	n[11] ^= byte(seq)
	return n
}

func (sc *srtpGCMCipher) encrypt(dst, plaintext, aad []byte, ssrc, roc uint32, seq uint16) []byte {
	nonce := sc.computeNonce(ssrc, roc, seq)
	return sc.aead.Seal(dst, nonce[:], plaintext, aad)
}

func (sc *srtpGCMCipher) decrypt(dst, ciphertext, aad []byte, ssrc, roc uint32, seq uint16) ([]byte, error) {
	if len(ciphertext) < srtpTagLen {
		return nil, errSRTPShort
	}
	nonce := sc.computeNonce(ssrc, roc, seq)
	return sc.aead.Open(dst, nonce[:], ciphertext, aad)
}

// estimateSRTPRoc implements RFC 3711 Section 3.3.1 signed 48-bit index estimation.
func estimateSRTPRoc(roc uint32, highestSeq, seq uint16) uint32 {
	v := roc
	if highestSeq < 32768 {
		if int32(seq)-int32(highestSeq) > 32768 {
			if roc > 0 {
				v = roc - 1
			}
		}
	} else {
		if int32(highestSeq)-32768 > int32(seq) {
			v = roc + 1
		}
	}
	return v
}

type srtpRXStream struct {
	initialized bool
	highestIdx  uint64
	replayMask  [srtpReplayWords]uint64
}

func (st *srtpRXStream) checkReplay(candIdx uint64) bool {
	if !st.initialized || candIdx > st.highestIdx {
		return true
	}
	diff := st.highestIdx - candIdx
	if diff >= srtpReplayWindowSize {
		return false
	}
	return (st.replayMask[diff/64] & (uint64(1) << (diff % 64))) == 0
}

func (st *srtpRXStream) commitReplay(candIdx uint64) {
	if !st.initialized {
		st.initialized = true
		st.highestIdx = candIdx
		st.replayMask[0] = 1
		return
	}
	if candIdx > st.highestIdx {
		shift := candIdx - st.highestIdx
		if shift >= srtpReplayWindowSize {
			st.replayMask = [srtpReplayWords]uint64{}
		} else {
			ws := int(shift / 64)
			bs := uint(shift % 64)
			for w := srtpReplayWords - 1; w >= ws; w-- {
				v := st.replayMask[w-ws] << bs
				if bs != 0 && w-ws > 0 {
					v |= st.replayMask[w-ws-1] >> (64 - bs)
				}
				st.replayMask[w] = v
			}
			for w := 0; w < ws; w++ {
				st.replayMask[w] = 0
			}
		}
		st.replayMask[0] |= 1
		st.highestIdx = candIdx
		return
	}
	diff := st.highestIdx - candIdx
	if diff < srtpReplayWindowSize {
		st.replayMask[diff/64] |= uint64(1) << (diff % 64)
	}
}

type srtpContext struct {
	cipher      *srtpGCMCipher
	rxMu        sync.Mutex
	rxState     map[uint32]*srtpRXStream
	lastUsedSeq []uint32
}

func newSRTPContext(masterKey, masterSalt []byte) (*srtpContext, error) {
	sc, err := newSRTPGCMCipher(masterKey, masterSalt)
	if err != nil {
		return nil, err
	}
	return &srtpContext{
		cipher:  sc,
		rxState: make(map[uint32]*srtpRXStream),
	}, nil
}

func (sc *srtpContext) decryptRTP(dst, ciphertext, aad []byte, ssrc uint32, seq uint16) ([]byte, error) {
	sc.rxMu.Lock()
	st := sc.rxState[ssrc]
	var candROC uint32
	if st != nil {
		candROC = estimateSRTPRoc(uint32(st.highestIdx>>16), uint16(st.highestIdx), seq)
		candIdx := (uint64(candROC) << 16) | uint64(seq)
		if !st.checkReplay(candIdx) {
			sc.rxMu.Unlock()
			return nil, errSRTPReplay
		}
	}
	sc.rxMu.Unlock()

	plain, err := sc.cipher.decrypt(dst, ciphertext, aad, ssrc, candROC, seq)
	if err != nil {
		return nil, err
	}

	candIdx := (uint64(candROC) << 16) | uint64(seq)
	sc.rxMu.Lock()
	st = sc.rxState[ssrc]
	if st == nil {
		if len(sc.rxState) >= maxTrackedSRTPSSRCs && len(sc.lastUsedSeq) > 0 {
			evict := sc.lastUsedSeq[0]
			sc.lastUsedSeq = sc.lastUsedSeq[1:]
			delete(sc.rxState, evict)
		}
		st = &srtpRXStream{}
		sc.rxState[ssrc] = st
		sc.lastUsedSeq = append(sc.lastUsedSeq, ssrc)
	} else if !st.checkReplay(candIdx) {
		sc.rxMu.Unlock()
		return nil, errSRTPReplay
	}
	st.commitReplay(candIdx)
	sc.rxMu.Unlock()
	return plain, nil
}

// srtpKeyPair holds exported directional AES-128-GCM keys from DTLS-SRTP.
type srtpKeyPair struct {
	tx *srtpContext
	rx *srtpContext
}

// deriveSRTPKeyPair splits a 56-byte RFC 5764 / RFC 7714 key block:
// clientKey(16) || serverKey(16) || clientSalt(12) || serverSalt(12).
func deriveSRTPKeyPair(keyBlock []byte, isClient bool) (*srtpKeyPair, error) {
	if len(keyBlock) != 56 {
		return nil, errors.New("webrtcobfs: invalid dtls-srtp key block length")
	}
	cKey := keyBlock[0:16]
	sKey := keyBlock[16:32]
	cSalt := keyBlock[32:44]
	sSalt := keyBlock[44:56]

	var txKey, txSalt, rxKey, rxSalt []byte
	if isClient {
		txKey, txSalt = cKey, cSalt
		rxKey, rxSalt = sKey, sSalt
	} else {
		txKey, txSalt = sKey, sSalt
		rxKey, rxSalt = cKey, cSalt
	}
	tx, err := newSRTPContext(txKey, txSalt)
	if err != nil {
		return nil, err
	}
	rx, err := newSRTPContext(rxKey, rxSalt)
	if err != nil {
		return nil, err
	}
	return &srtpKeyPair{tx: tx, rx: rx}, nil
}

// encryptSRTCP implements RFC 7714 Section 9.1 AEAD AES-128-GCM for RTCP.
func (sc *srtpGCMCipher) encryptSRTCP(plain []byte, ssrc, index uint32) []byte {
	if len(plain) < 8 {
		return nil
	}
	idx := index & 0x7FFFFFFF
	idxWord := idx | 0x80000000 // E=1 encrypted
	out := make([]byte, len(plain)+srtpTagLen+4)
	copy(out[0:8], plain[0:8])
	binary.BigEndian.PutUint32(out[len(plain)+srtpTagLen:], idxWord)
	aad := make([]byte, 12)
	copy(aad[0:8], out[0:8])
	binary.BigEndian.PutUint32(aad[8:12], idxWord)
	nonce := sc.computeNonce(ssrc, idx>>16, uint16(idx))
	sc.aead.Seal(out[8:8], nonce[:], plain[8:], aad)
	return out
}
