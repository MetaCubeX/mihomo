package seal

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"time"

	"github.com/metacubex/mihomo/transport/nakis/internal/paw"
)

func epochOf(t time.Time) uint64 {
	sec := t.Unix()
	if sec <= 0 {
		return 0
	}
	return uint64(sec) / EpochSeconds
}

func epochWithin(epoch, now uint64) bool {
	if epoch > now {
		return epoch-now <= epochWindow
	}
	return now-epoch <= epochWindow
}

func epochBytes(epoch uint64) [epochSize]byte {
	var b [epochSize]byte
	binary.BigEndian.PutUint64(b[:], epoch)
	return b
}

func hmacSum(key []byte, parts ...[]byte) [32]byte {
	mac := hmac.New(sha256.New, key)
	for _, p := range parts {
		mac.Write(p)
	}
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

func makeAuthKey(k paw.Key) ([32]byte, error) {
	var zero [32]byte
	if k.Zero() {
		return zero, errors.New("seal: key must not be all zero")
	}
	return k.Knead(labelAuth), nil
}

func epochKey(authKey [32]byte, epoch uint64) [32]byte {
	eb := epochBytes(epoch)
	return hmacSum(authKey[:], []byte(labelEpoch), eb[:])
}

func deriveHandshakeKey(ek [32]byte, transcript []byte) [32]byte {
	return hmacSum(ek[:], []byte(labelKeys), transcript)
}

func deriveDataMaterial(k0 [32]byte, clientToServer bool, epoch uint64) ([32]byte, [12]byte) {
	keyLabel, nonceLabel := labelS2CKey, labelS2CNonce
	if clientToServer {
		keyLabel, nonceLabel = labelC2SKey, labelC2SNonce
	}
	eb := epochBytes(epoch)
	key := hmacSum(k0[:], []byte(keyLabel), eb[:])
	nonceSum := hmacSum(k0[:], []byte(nonceLabel), eb[:])
	var base [12]byte
	copy(base[:], nonceSum[:12])
	return key, base
}

func hmacProof(authKey [32]byte, label string, transcript []byte) [32]byte {
	return hmacSum(authKey[:], []byte(label), transcript)
}

func dirByte(clientToServer bool) [1]byte {
	if clientToServer {
		return [1]byte{1}
	}
	return [1]byte{0}
}

func epochMask(k0 [32]byte, clientToServer bool) [epochSize]byte {
	d := dirByte(clientToServer)
	sum := hmacSum(k0[:], []byte(labelHdrEpoch), d[:])
	var out [epochSize]byte
	copy(out[:], sum[:epochSize])
	return out
}

func seqMask(k0 [32]byte, clientToServer bool, epoch uint64) [seqSize]byte {
	d := dirByte(clientToServer)
	eb := epochBytes(epoch)
	sum := hmacSum(k0[:], []byte(labelHdrSeq), d[:], eb[:])
	var out [seqSize]byte
	copy(out[:], sum[:seqSize])
	return out
}

func xorInto(dst, mask []byte) {
	for i := 0; i < len(dst) && i < len(mask); i++ {
		dst[i] ^= mask[i]
	}
}
