// Package httpht carries a tsudoku connection over HTTP requests that pass
// through CDNs: pushes take the upstream bytes, one streaming pull at a
// time takes the downstream. See docs/protocol.md, "httpht".
package httpht

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"

	"golang.org/x/crypto/sha3"
)

// Every request is a POST to prefix/token, with
//
//	token  = base64url(nonce(12) | masked(21) | tag(8) | padding(0..15))
//	masked = sid(16) | kind(1) | seq(4)   XOR SHAKE256(k | nonce)
//	tag    = HMAC-SHA256(k, nonce | masked)[:8]
//	k      = SHA-256("tsudoku httpht" | server public key, as configured)
//
// so every path is fresh, of varying length, and has nothing fixed beyond
// the prefix. The server ignores the prefix.
const (
	kindPush  = 0
	kindPull  = 1
	nonceSize = 12
	fieldSize = 16 + 1 + 4
	tagSize   = 8
	maxPad    = 15
)

var b64 = base64.RawURLEncoding

type token struct {
	sid  [16]byte
	kind byte
	seq  uint32 // push: position among pushes; pull: position among pulls
}

func deriveKey(serverKey string) []byte {
	k := sha256.Sum256([]byte("tsudoku httpht" + serverKey))
	return k[:]
}

func mask(k, nonce, b []byte) {
	s := sha3.NewShake256()
	s.Write(k)
	s.Write(nonce)
	var ks [fieldSize]byte
	s.Read(ks[:])
	subtle.XORBytes(b, b, ks[:])
}

func tag(k, b []byte) []byte {
	m := hmac.New(sha256.New, k)
	m.Write(b)
	return m.Sum(nil)[:tagSize]
}

func (t token) encode(k []byte) string {
	var pad [1]byte
	rand.Read(pad[:])
	b := make([]byte, nonceSize, nonceSize+fieldSize+tagSize+maxPad)
	rand.Read(b)
	b = append(b, t.sid[:]...)
	b = append(b, t.kind)
	b = binary.BigEndian.AppendUint32(b, t.seq)
	mask(k, b[:nonceSize], b[nonceSize:])
	b = append(b, tag(k, b)...)
	n := len(b)
	b = b[:n+int(pad[0]&maxPad)]
	rand.Read(b[n:])
	return b64.EncodeToString(b)
}

func parseToken(k []byte, s string) (t token, ok bool) {
	b, err := b64.DecodeString(s)
	const n = nonceSize + fieldSize
	if err != nil || len(b) < n+tagSize || len(b) > n+tagSize+maxPad ||
		!hmac.Equal(tag(k, b[:n]), b[n:n+tagSize]) {
		return t, false
	}
	mask(k, b[:nonceSize], b[nonceSize:n])
	f := b[nonceSize:]
	copy(t.sid[:], f)
	t.kind, t.seq = f[16], binary.BigEndian.Uint32(f[17:])
	return t, t.kind <= kindPull
}
