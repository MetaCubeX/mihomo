package tsubasa

import (
	"bytes"
	"context"
	"time"

	"github.com/metacubex/mlkem"
)

// Peers that do not include pieces in a native hello run the two-stage
// exchange (§6). Phase zero must never carry application traffic in this case.
const (
	// The repair for each key or ciphertext uses the next kind.
	kemPublicKey  = 1
	kemCiphertext = 3
	kemRequest    = 5

	kemHeaderSize = 4 + 4 + 1 // type, kind, count, index, seed and length
	kemMinSize    = 100
	kemMaxSize    = 231
	kemPiece      = kemMinSize - kemHeaderSize - symbolLengthSize
	kemRetry      = 250 * time.Millisecond
)

type kemExchange struct {
	start    time.Time
	window   *wire
	sources  [][]byte
	parity   []repair
	reply    [][]byte
	requests [1 << 8]bool // one per request index
}

func kemSplit(data []byte) [][]byte {
	n := (len(data) + kemPiece - 1) / kemPiece
	padded := make([]byte, n*kemPiece)
	copy(padded, data)
	return splitSymbols(padded, n)
}

func kemFrame(kind, n, index byte, seed uint32, p []byte) []byte {
	b := be.AppendUint32([]byte{frameKEM, kind, n, index}, seed)
	b = append(append(b, byte(len(p))), p...)
	size := kemMinSize + int(randomBytes(1)[0])%(kemMaxSize-kemMinSize+1)
	return append(b, make([]byte, size-len(b))...)
}

func kemFlight(src [][]byte, kind byte, extra bool) [][]byte {
	n := byte(len(src))
	var frames [][]byte
	if !extra {
		for i, p := range src {
			frames = append(frames, kemFrame(kind, n, byte(i), 0, p))
		}
	}
	for i := 0; i < int(n)+2; i++ {
		seed := randomID()
		frames = append(frames, kemFrame(kind+1, n, 0, seed, encodeRepair(src, seed, true)))
	}
	return frames
}

func (k *kemExchange) collect(p []byte, base byte, size int) []byte {
	r := cursor{b: p}
	kind, n, i := r.u8(), int(r.u8()), int(r.u8())
	seed := r.u32()
	piece := r.vector8()
	if r.bad || n != (size+kemPiece-1)/kemPiece {
		return nil
	}
	if k.sources == nil {
		k.sources = make([][]byte, n)
	}
	switch {
	case kind == base && i < n && len(piece) == kemPiece:
		k.sources[i] = piece
	case kind == base+1 && len(piece) == kemPiece+symbolLengthSize && len(k.parity) < n+4:
		k.parity = append(k.parity, repair{seed, piece})
	default:
		return nil
	}
	if !recoverSymbols(k.sources, k.parity, true) {
		return nil
	}
	return bytes.Join(k.sources, nil)[:size]
}

func (x *clientExchange) runKEM(ctx context.Context, conn dialedSocket, w *wire) error {
	src := kemSplit(x.ek)
	var exchange kemExchange
	b := make([]byte, 2048)
	for i := 0; ctx.Err() == nil; i++ {
		var frames [][]byte
		if i == 0 || exchange.sources == nil {
			frames = kemFlight(src, kemPublicKey, i != 0)
		}
		if i != 0 {
			frames = append(frames, kemFrame(kemRequest, byte(len(exchange.parity)), byte(i), 0, nil))
		}
		for _, frame := range frames {
			data, err := w.seal(frame)
			if err != nil {
				return err
			}
			if _, err = conn.WriteTo(data, conn.remote); err != nil {
				return err
			}
		}
		if err := conn.SetReadDeadline(time.Now().Add(kemRetry)); err != nil {
			return err
		}
		for {
			n, _, err := conn.ReadFrom(b)
			if err != nil {
				if timeout(err) {
					break
				}
				return err
			}
			p, _, _, _ := w.open(b[:n])
			if len(p) == 0 || p[0]&frameTypeMask != frameKEM {
				continue
			}
			ct := exchange.collect(p[1:], kemCiphertext, mlkem.CiphertextSize768)
			if ct == nil {
				continue
			}
			secret, err := x.kem.Decapsulate(ct)
			if err != nil {
				return err
			}
			w.keys = upgrade(w.chain, secret, x.ek, ct, false, true)
			w.chain = nil
			return conn.SetReadDeadline(time.Time{})
		}
	}
	return ctx.Err()
}

func (s *session) processKEM(p []byte) bool {
	if len(p) < kemHeaderSize || p[0]&frameTypeMask != frameKEM || s.kem == nil {
		return false
	}
	k := s.kem
	if k.reply != nil {
		if p[1] != kemRequest || k.requests[p[3]] {
			return false
		}
		k.requests[p[3]] = true
	} else {
		ek := k.collect(p[1:], kemPublicKey, mlkem.EncapsulationKeySize768)
		if ek == nil {
			return true
		}
		pub, err := mlkem.NewEncapsulationKey768(ek)
		if err != nil {
			return false
		}
		secret, ct := pub.Encapsulate()
		previous := *s.wire
		k.window = &previous
		s.wire.keys = upgrade(s.wire.chain, secret, ek, ct, false, false)
		s.wire.chain = nil
		k.reply = kemSplit(ct)
	}
	for _, frame := range kemFlight(k.reply, kemCiphertext, p[1] == kemRequest) {
		wire, err := k.window.seal(frame)
		if err != nil {
			return false
		}
		s.queueSealed(wire)
	}
	return true
}

func (s *session) handleKEM(b []byte) bool {
	if k := s.kem; k.window != nil && time.Since(k.start) < handshakeTimeout {
		p, _, _, _ := k.window.open(b)
		return s.processKEM(p)
	}
	return false
}
