package seal

import (
	"fmt"
	"math/rand/v2"
	"net"
)

func randomPadLen(max int) int {
	if max <= 0 {
		return 0
	}
	return rand.IntN(max + 1)
}

func fillRandom(dst []byte) {
	for len(dst) >= 8 {
		v := rand.Uint64()
		for i := 0; i < 8; i++ {
			dst[i] = byte(v >> (8 * i))
		}
		dst = dst[8:]
	}
	if len(dst) > 0 {
		v := rand.Uint64()
		for i := range dst {
			dst[i] = byte(v >> (8 * i))
		}
	}
}

func padBytes(maxPad int) []byte {
	n := randomPadLen(maxPad)
	if n == 0 {
		return nil
	}
	b := make([]byte, n)
	fillRandom(b)
	return b
}

func readPad(raw net.Conn, maxPad int) ([]byte, error) {
	var b [1]byte
	if err := readExact(raw, b[:]); err != nil {
		return nil, err
	}
	n := int(b[0])
	if n > maxPad {
		return nil, fmt.Errorf("%w: padding %d", ErrProtocol, n)
	}
	if n == 0 {
		return nil, nil
	}
	pad := make([]byte, n)
	if err := readExact(raw, pad); err != nil {
		return nil, err
	}
	return pad, nil
}
