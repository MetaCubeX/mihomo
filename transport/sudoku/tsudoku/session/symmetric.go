package session

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"io"

	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/sha3"
)

const (
	protocol = "tsudoku/1"
	tagSize  = 16
)

// transcript follows the Noise symmetric state: h hashes everything sent,
// ck chains every Diffie-Hellman result.
type transcript struct {
	h, ck []byte
}

func newTranscript(serverKey []byte) *transcript {
	h := sha256.Sum256(append([]byte(protocol), serverKey...))
	return &transcript{h: h[:], ck: h[:]}
}

func (t *transcript) absorb(b []byte) {
	h := sha256.New()
	h.Write(t.h)
	h.Write(b)
	t.h = h.Sum(nil)
}

// mix chains a Diffie-Hellman result into ck and returns a fresh key.
func (t *transcript) mix(dh []byte) []byte {
	prk := hkdf.Extract(sha256.New, dh, t.ck)
	t.ck = expand(prk, "ck")
	return expand(prk, "k")
}

// key derives a session key from the current chain.
func (t *transcript) key(label string) []byte {
	return expand(t.ck, label)
}

func expand(prk []byte, label string) []byte {
	k := make([]byte, 32)
	io.ReadFull(hkdf.Expand(sha256.New, prk, []byte(label)), k)
	return k
}

// xor masks b in place with SHAKE256(label || k). Every k is used for one
// message only, so no nonce is needed.
func xor(k []byte, label string, b []byte) {
	s := sha3.NewShake256()
	s.Write([]byte(label))
	s.Write(k)
	ks := make([]byte, len(b))
	s.Read(ks)
	subtle.XORBytes(b, b, ks)
}

// tag authenticates the transcript so far plus b.
func (t *transcript) tag(k, b []byte) []byte {
	m := hmac.New(sha256.New, k)
	m.Write(t.h)
	m.Write(b)
	return m.Sum(nil)[:tagSize]
}
