package paw

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

const Size = 32

type Key [Size]byte

func (k Key) String() string {
	return base64.RawURLEncoding.EncodeToString(k[:])
}

func (k Key) Zero() bool {
	var z Key
	return k == z
}

func (k Key) Knead(label string, parts ...[]byte) [Size]byte {
	h := hmac.New(sha256.New, k[:])
	h.Write([]byte(label))
	for _, p := range parts {
		h.Write(p)
	}
	var out [Size]byte
	copy(out[:], h.Sum(nil))
	return out
}

func Hatch() (Key, error) {
	var k Key
	for {
		if _, err := rand.Read(k[:]); err != nil {
			return Key{}, err
		}
		if !k.Zero() {
			return k, nil
		}
	}
}

func Pick(s string) (Key, error) {
	var k Key
	s = strings.TrimSpace(s)
	if s == "" {
		return k, errors.New("key is empty")
	}
	var raw []byte
	var last error
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		b, err := enc.DecodeString(s)
		if err == nil {
			raw = b
			last = nil
			break
		}
		last = err
	}
	if raw == nil {
		return k, fmt.Errorf("key: invalid base64: %w", last)
	}
	if len(raw) != Size {
		return k, fmt.Errorf("key: want %d bytes, got %d", Size, len(raw))
	}
	copy(k[:], raw)
	if k.Zero() {
		return k, errors.New("key must not be all zero")
	}
	return k, nil
}
