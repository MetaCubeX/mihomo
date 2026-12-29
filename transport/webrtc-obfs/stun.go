package webrtcobfs

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash/crc32"
	"net"
)

const (
	stunHeaderLen      = 20
	stunMagicCookie    = 0x2112A442
	stunFingerprintXOR = 0x5354554E

	stunTypeBindingRequest  = 0x0001
	stunTypeBindingResponse = 0x0101

	stunAttrUsername         = 0x0006
	stunAttrMessageIntegrity = 0x0008
	stunAttrXORMappedAddress = 0x0020
	stunAttrPriority         = 0x0024
	stunAttrFingerprint      = 0x8028
	stunAttrICEControlling   = 0x802A
)

var (
	errSTUNInvalid = errors.New("webrtcobfs: invalid stun packet")
)

type stunMsg struct {
	msgType   uint16
	txID      [12]byte
	username  string
	hasUser   bool
	hasMI     bool
	miOffset  int
	miValue   [20]byte
	xorAddrIP net.IP
	xorPort   int
	raw       []byte
}

// DeriveSTUNSecret derives a domain-separated short-term ICE/STUN secret from a shared password.
func DeriveSTUNSecret(password string) string {
	h := hmac.New(sha256.New, []byte("aetheria-webrtc-stun-v1"))
	h.Write([]byte(password))
	return hex.EncodeToString(h.Sum(nil))
}

func isSTUNPacket(b []byte) bool {
	return len(b) >= stunHeaderLen &&
		b[0] <= 0x03 &&
		binary.BigEndian.Uint32(b[4:8]) == stunMagicCookie
}

func parseSTUN(raw []byte) (stunMsg, error) {
	var m stunMsg
	if len(raw) < stunHeaderLen {
		return m, errSTUNInvalid
	}
	msgLen := int(binary.BigEndian.Uint16(raw[2:4]))
	if msgLen%4 != 0 || stunHeaderLen+msgLen > len(raw) {
		return m, errSTUNInvalid
	}
	if binary.BigEndian.Uint32(raw[4:8]) != stunMagicCookie {
		return m, errSTUNInvalid
	}
	m.msgType = binary.BigEndian.Uint16(raw[0:2])
	copy(m.txID[:], raw[8:20])
	m.raw = raw[:stunHeaderLen+msgLen]

	off := stunHeaderLen
	end := stunHeaderLen + msgLen
	for off+4 <= end {
		attrType := binary.BigEndian.Uint16(m.raw[off : off+2])
		attrLen := int(binary.BigEndian.Uint16(m.raw[off+2 : off+4]))
		valStart := off + 4
		valEnd := valStart + attrLen
		if valEnd > end {
			return m, errSTUNInvalid
		}
		val := m.raw[valStart:valEnd]
		switch attrType {
		case stunAttrUsername:
			m.username = string(val)
			m.hasUser = true
		case stunAttrMessageIntegrity:
			if attrLen != 20 {
				return m, errSTUNInvalid
			}
			m.hasMI = true
			m.miOffset = off
			copy(m.miValue[:], val)
		case stunAttrXORMappedAddress:
			if len(val) >= 8 && val[1] == 0x01 {
				m.xorPort = int(binary.BigEndian.Uint16(val[2:4]) ^ uint16(stunMagicCookie>>16))
				var ip [4]byte
				binary.BigEndian.PutUint32(ip[:], binary.BigEndian.Uint32(val[4:8])^stunMagicCookie)
				m.xorAddrIP = net.IPv4(ip[0], ip[1], ip[2], ip[3])
			} else if len(val) >= 20 && val[1] == 0x02 {
				m.xorPort = int(binary.BigEndian.Uint16(val[2:4]) ^ uint16(stunMagicCookie>>16))
				ip := make(net.IP, 16)
				var mask [16]byte
				binary.BigEndian.PutUint32(mask[0:4], stunMagicCookie)
				copy(mask[4:16], m.txID[:])
				for i := 0; i < 16; i++ {
					ip[i] = val[4+i] ^ mask[i]
				}
				m.xorAddrIP = ip
			}
		case stunAttrFingerprint:
			if attrLen != 4 {
				return m, errSTUNInvalid
			}
			want := crc32.ChecksumIEEE(m.raw[:off]) ^ stunFingerprintXOR
			if binary.BigEndian.Uint32(val) != want {
				return m, errSTUNInvalid
			}
		}
		pad := (4 - (attrLen % 4)) % 4
		off = valEnd + pad
	}
	return m, nil
}

// verifyIntegrity verifies RFC 5389 MESSAGE-INTEGRITY using HMAC-SHA1 over the header
// (with length adjusted to end right after MESSAGE-INTEGRITY) and preceding attributes.
func (m *stunMsg) verifyIntegrity(secret string) bool {
	if !m.hasMI || secret == "" {
		return false
	}
	// Length up to and including the 24-byte MESSAGE-INTEGRITY attribute.
	adjLen := m.miOffset + 24 - stunHeaderLen
	if adjLen < 0 || m.miOffset > len(m.raw) {
		return false
	}
	h := hmac.New(sha1.New, []byte(secret))
	var hdr [stunHeaderLen]byte
	copy(hdr[:], m.raw[:stunHeaderLen])
	binary.BigEndian.PutUint16(hdr[2:4], uint16(adjLen))
	h.Write(hdr[:])
	h.Write(m.raw[stunHeaderLen:m.miOffset])
	return hmac.Equal(h.Sum(nil), m.miValue[:])
}

func appendSTUNAttr(buf []byte, attrType uint16, val []byte) []byte {
	var ah [4]byte
	binary.BigEndian.PutUint16(ah[0:2], attrType)
	binary.BigEndian.PutUint16(ah[2:4], uint16(len(val)))
	buf = append(buf, ah[:]...)
	buf = append(buf, val...)
	for pad := (4 - (len(val) % 4)) % 4; pad > 0; pad-- {
		buf = append(buf, 0)
	}
	return buf
}

func appendSTUNIntegrity(buf []byte, secret string) []byte {
	adjLen := len(buf) + 24 - stunHeaderLen
	binary.BigEndian.PutUint16(buf[2:4], uint16(adjLen))
	h := hmac.New(sha1.New, []byte(secret))
	h.Write(buf)
	sum := h.Sum(nil)
	return appendSTUNAttr(buf, stunAttrMessageIntegrity, sum)
}

func appendSTUNFingerprint(buf []byte) []byte {
	adjLen := len(buf) + 8 - stunHeaderLen
	binary.BigEndian.PutUint16(buf[2:4], uint16(adjLen))
	fp := crc32.ChecksumIEEE(buf) ^ stunFingerprintXOR
	var val [4]byte
	binary.BigEndian.PutUint32(val[:], fp)
	return appendSTUNAttr(buf, stunAttrFingerprint, val[:])
}

func buildSTUNBindingRequest(username, secret string, priority uint32, controlling uint64) ([]byte, [12]byte) {
	var txID [12]byte
	_, _ = rand.Read(txID[:])
	buf := make([]byte, stunHeaderLen, 128)
	binary.BigEndian.PutUint16(buf[0:2], stunTypeBindingRequest)
	binary.BigEndian.PutUint32(buf[4:8], stunMagicCookie)
	copy(buf[8:20], txID[:])

	if username != "" {
		buf = appendSTUNAttr(buf, stunAttrUsername, []byte(username))
	}
	var pval [4]byte
	binary.BigEndian.PutUint32(pval[:], priority)
	buf = appendSTUNAttr(buf, stunAttrPriority, pval[:])

	var cval [8]byte
	binary.BigEndian.PutUint64(cval[:], controlling)
	buf = appendSTUNAttr(buf, stunAttrICEControlling, cval[:])

	if secret != "" {
		buf = appendSTUNIntegrity(buf, secret)
	}
	buf = appendSTUNFingerprint(buf)
	binary.BigEndian.PutUint16(buf[2:4], uint16(len(buf)-stunHeaderLen))
	return buf, txID
}

func buildSTUNBindingResponse(txID [12]byte, clientAddr *net.UDPAddr, secret string) []byte {
	buf := make([]byte, stunHeaderLen, 96)
	binary.BigEndian.PutUint16(buf[0:2], stunTypeBindingResponse)
	binary.BigEndian.PutUint32(buf[4:8], stunMagicCookie)
	copy(buf[8:20], txID[:])

	if ip4 := clientAddr.IP.To4(); ip4 != nil {
		var val [8]byte
		val[1] = 0x01
		binary.BigEndian.PutUint16(val[2:4], uint16(clientAddr.Port)^uint16(stunMagicCookie>>16))
		binary.BigEndian.PutUint32(val[4:8], binary.BigEndian.Uint32(ip4)^stunMagicCookie)
		buf = appendSTUNAttr(buf, stunAttrXORMappedAddress, val[:])
	} else if ip16 := clientAddr.IP.To16(); ip16 != nil {
		var val [20]byte
		val[1] = 0x02
		binary.BigEndian.PutUint16(val[2:4], uint16(clientAddr.Port)^uint16(stunMagicCookie>>16))
		var mask [16]byte
		binary.BigEndian.PutUint32(mask[0:4], stunMagicCookie)
		copy(mask[4:16], txID[:])
		for i := 0; i < 16; i++ {
			val[4+i] = ip16[i] ^ mask[i]
		}
		buf = appendSTUNAttr(buf, stunAttrXORMappedAddress, val[:])
	}

	if secret != "" {
		buf = appendSTUNIntegrity(buf, secret)
	}
	buf = appendSTUNFingerprint(buf)
	binary.BigEndian.PutUint16(buf[2:4], uint16(len(buf)-stunHeaderLen))
	return buf
}
