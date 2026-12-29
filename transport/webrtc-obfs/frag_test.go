package webrtcobfs

import (
	"bytes"
	"crypto/rand"
	"testing"
	"time"
)

func TestSplitRTPPayload(t *testing.T) {
	if got := splitRTPPayload(make([]byte, maxRTPFragPayload), maxRTPFragPayload); got != nil {
		t.Fatalf("expected nil for payload at threshold, got %d chunks", len(got))
	}

	p1250 := make([]byte, 1250)
	chunks := splitRTPPayload(p1250, maxRTPFragPayload)
	if len(chunks) != 2 {
		t.Fatalf("expected 2 chunks for 1250B, got %d", len(chunks))
	}
	if len(chunks[0]) != 625 || len(chunks[1]) != 625 {
		t.Fatalf("expected even 625/625 split, got %d/%d", len(chunks[0]), len(chunks[1]))
	}

	p1350 := make([]byte, 1350)
	chunks = splitRTPPayload(p1350, maxRTPFragPayload)
	if len(chunks) != 3 {
		t.Fatalf("expected 3 chunks for 1350B, got %d", len(chunks))
	}
	for i, c := range chunks {
		if len(c) != 450 {
			t.Fatalf("chunk %d: expected 450B, got %dB", i, len(c))
		}
	}
}

func TestRTPFragReassembler(t *testing.T) {
	var r rtpFragReassembler
	now := time.Now().UnixNano()
	dst := make([]byte, 2048)

	orig := make([]byte, 1250)
	_, _ = rand.Read(orig)
	chunks := splitRTPPayload(orig, maxRTPFragPayload)

	// Out-of-order + duplicate chunk 1
	if n, ok := r.push(dst, 7, 1, 2, chunks[1], now); ok || n != 0 {
		t.Fatalf("expected incomplete after first chunk, got n=%d ok=%v", n, ok)
	}
	if n, ok := r.push(dst, 7, 1, 2, chunks[1], now); ok || n != 0 {
		t.Fatalf("expected duplicate chunk to remain incomplete, got n=%d ok=%v", n, ok)
	}
	n, ok := r.push(dst, 7, 0, 2, chunks[0], now)
	if !ok || n != len(orig) {
		t.Fatalf("expected reassembled %dB, got n=%d ok=%v", len(orig), n, ok)
	}
	if !bytes.Equal(dst[:n], orig) {
		t.Fatalf("reassembled payload mismatch")
	}

	// TTL eviction
	if _, ok := r.push(dst, 9, 0, 2, chunks[0], now); ok {
		t.Fatalf("expected incomplete")
	}
	expiredNow := now + int64(rtpFragTTL) + int64(time.Millisecond)
	if _, ok := r.push(dst, 9, 1, 2, chunks[1], expiredNow); ok {
		t.Fatalf("expected expired fragment group not to reassemble")
	}

	// Buffer too small
	small := make([]byte, 100)
	if _, ok := r.push(small, 11, 0, 2, chunks[0], expiredNow); ok {
		t.Fatalf("expected incomplete")
	}
	if _, ok := r.push(small, 11, 1, 2, chunks[1], expiredNow); ok {
		t.Fatalf("expected failure when dst is smaller than reassembled datagram")
	}
}

func TestVP8FragmentedSRTPRoundTrip(t *testing.T) {
	key := make([]byte, 16)
	salt := make([]byte, 12)
	_, _ = rand.Read(key)
	_, _ = rand.Read(salt)

	tx, err := newSRTPContext(key, salt)
	if err != nil {
		t.Fatalf("newSRTPContext tx: %v", err)
	}
	rx, err := newSRTPContext(key, salt)
	if err != nil {
		t.Fatalf("newSRTPContext rx: %v", err)
	}

	var txMedia, rxMedia rtpState
	txMedia.init()
	rxMedia.init()

	orig := make([]byte, 1250)
	_, _ = rand.Read(orig)
	chunks := splitRTPPayload(orig, maxRTPFragPayload)
	if len(chunks) != 2 {
		t.Fatalf("expected 2 chunks, got %d", len(chunks))
	}

	now := time.Now()
	nowNs := now.UnixNano()
	dst := make([]byte, 2048)

	for i, chunk := range chunks {
		buf := make([]byte, 1500)
		sameTS := i > 0
		meta := [2]byte{42, (uint8(i) << 4) | uint8(len(chunks))}
		n := wrapRTP(buf, chunk, &txMedia, now, false, sameTS, &meta, tx)
		if n <= 0 {
			t.Fatalf("wrap chunk %d failed", i)
		}
		if n >= 689 {
			t.Fatalf("chunk %d wire UDP length %d >= 689B (Vodafone safe limit)", i, n)
		}

		decLen, ok := unwrapRTP(dst, buf[:n], rx, &rxMedia.fragReasm, nowNs)
		if !ok {
			t.Fatalf("unwrap chunk %d failed", i)
		}
		if i < len(chunks)-1 {
			if decLen != 0 {
				t.Fatalf("expected 0B before final fragment, got %dB", decLen)
			}
		} else {
			if decLen != len(orig) {
				t.Fatalf("expected %dB after final fragment, got %dB", len(orig), decLen)
			}
			if !bytes.Equal(dst[:decLen], orig) {
				t.Fatalf("round-trip payload mismatch")
			}
		}
	}
}
