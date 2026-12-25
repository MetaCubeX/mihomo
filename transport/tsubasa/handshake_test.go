//go:build !no_tsubasa

package tsubasa

import (
	"bytes"
	"context"
	"crypto/aes"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

func loopbackKeys(t *testing.T) *sessionKeys {
	t.Helper()
	aead, err := packetAEAD(make([]byte, 32), "loopback", nil)
	if err != nil {
		t.Fatal(err)
	}
	return &sessionKeys{id: 1, send: aead, recv: aead}
}

func TestSessionReplayWindow(t *testing.T) {
	s := loopbackKeys(t)
	seal := func(path byte) []byte {
		packet, err := s.seal(path, []byte{3})
		if err != nil {
			t.Fatal(err)
		}
		return packet
	}
	check := func(packet []byte, accept bool) {
		t.Helper()
		if _, _, _, err := s.open(bytes.Clone(packet)); (err == nil) != accept {
			t.Fatalf("packet %x: want accepted=%t, got %v", packet[4:12], accept, err)
		}
	}
	first, second, stale := seal(0), seal(0), seal(0)
	forged := bytes.Clone(first)
	binary.BigEndian.PutUint64(forged[4:], 1<<20)
	check(forged, false)
	check(second, true)
	check(first, true)
	check(first, false)
	s.next[0].Store(1 << 20)
	check(seal(0), true)
	check(stale, false)
	check(seal(1), true)
	s.next[0].Store(numberLimit)
	if _, err := s.seal(0, []byte{3}); err == nil {
		t.Fatal("accepted an exhausted counter")
	}
}

func TestSessionConcurrentPackets(t *testing.T) {
	s := loopbackKeys(t)
	block, err := aes.NewCipher(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	s.mask = packetMask{block: block, tls: true}
	s.phase = phaseBit
	frame := []byte{0x0f, 0, 0, 0, 0, 0, 1}
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			packet, err := s.seal(15, frame)
			if err != nil {
				t.Error(err)
				return
			}
			if !bytes.Equal(packet[:3], []byte{0x17, 3, 3}) || int(binary.BigEndian.Uint16(packet[3:])) != len(packet)-5 {
				t.Error("bad obfuscation prefix")
			}
			path, counter, got, err := s.open(packet)
			if err != nil || path != 15 || counter>>56 != 0x8f || counter&(numberLimit-1) >= 64 || !bytes.Equal(got, frame) {
				t.Errorf("bad path %d, counter %x or payload: %v", path, counter, err)
			}
		}()
	}
	wg.Wait()
}

func TestSessionKEMPhase(t *testing.T) {
	initial, data := loopbackKeys(t), loopbackKeys(t)
	initial.kemOnly = true
	kem, keepalive := []byte{0x80 | kemFrameType}, []byte{3}
	if _, err := initial.seal(0, keepalive); err == nil {
		t.Fatal("sent application data during KEM")
	}
	if _, err := data.seal(0, kem); err == nil {
		t.Fatal("sent KEM as application data")
	}
	packet, err := initial.seal(0, kem)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err = data.open(packet); err == nil {
		t.Fatal("accepted KEM as application data")
	}
	data.phase = phaseBit
	packet, err = data.seal(0, keepalive)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err = initial.open(packet); err == nil {
		t.Fatal("accepted a packet from another phase")
	}
}

func TestHandshakeCapabilities(t *testing.T) {
	body := make([]byte, 12)
	binary.BigEndian.PutUint32(body[8:], 7)
	body = append(body, 1, 1, 2, 99, 1, 7, 2, 1, 0xff, 0)
	id, caps, err := parseResponse(body)
	if err != nil || id != 7 || caps != clientCaps {
		t.Fatalf("session %d, caps %x: %v", id, caps, err)
	}
	body[len(body)-2] = capDatagrams
	if _, _, err = parseResponse(body); !errors.Is(err, errNoStreams) {
		t.Fatalf("server without streams: %v", err)
	}
	if _, _, err = parseResponse(body[:len(body)-2]); err == nil {
		t.Fatal("accepted a truncated capabilities field")
	}
}

func TestHandshakeCancellation(t *testing.T) {
	client, peer := net.Pipe()
	defer client.Close()
	defer peer.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := handshake(ctx, client, make([]byte, 32), false, "")
		done <- err
	}()
	if err := peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, err := peer.Read(make([]byte, 512)); err != nil || n < 128 || n > 280 {
		t.Fatalf("handshake init size %d: %v", n, err)
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("cancellation did not interrupt handshake")
	}
}
