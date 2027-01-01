package webrtcobfs

import (
	"bytes"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestSTUNRoundTripAndIntegrity(t *testing.T) {
	secret := DeriveSTUNSecret("shared-test-secret")
	wrongSecret := DeriveSTUNSecret("wrong-secret")

	req, txID := buildSTUNBindingRequest("abcd:1234", secret, 2130706431, 0x0102030405060708)
	if !isSTUNPacket(req) {
		t.Fatal("expected STUN packet")
	}

	parsed, err := parseSTUN(req)
	if err != nil {
		t.Fatalf("parseSTUN request: %v", err)
	}
	if parsed.msgType != stunTypeBindingRequest {
		t.Fatalf("unexpected msgType: 0x%x", parsed.msgType)
	}
	if parsed.txID != txID {
		t.Fatalf("txID mismatch")
	}
	if parsed.username != "abcd:1234" {
		t.Fatalf("unexpected username: %q", parsed.username)
	}
	if !parsed.verifyIntegrity(secret) {
		t.Fatal("expected integrity verification to succeed")
	}
	if parsed.verifyIntegrity(wrongSecret) {
		t.Fatal("expected integrity verification to fail with wrong secret")
	}

	for _, addr := range []*net.UDPAddr{
		{IP: net.ParseIP("198.51.100.42").To4(), Port: 54321},
		{IP: net.ParseIP("2001:db8::42"), Port: 12345},
	} {
		resp := buildSTUNBindingResponse(txID, addr, secret)
		if !isSTUNPacket(resp) {
			t.Fatalf("expected STUN response for %s", addr)
		}
		pr, err := parseSTUN(resp)
		if err != nil {
			t.Fatalf("parseSTUN response (%s): %v", addr, err)
		}
		if pr.msgType != stunTypeBindingResponse {
			t.Fatalf("unexpected response msgType: 0x%x", pr.msgType)
		}
		if pr.txID != txID {
			t.Fatalf("response txID mismatch")
		}
		if !pr.verifyIntegrity(secret) {
			t.Fatalf("expected response integrity verification to succeed for %s", addr)
		}
	}
}

func TestDTLSLiteHandshakeAndSRTPKeys(t *testing.T) {
	var cookieSecret [32]byte
	srv := newDTLSLiteServer(cookieSecret)
	cli := newDTLSLiteClient()

	c2s := [][]byte{cli.start()}
	var s2c [][]byte

	for step := 0; step < 20 && !(cli.done && srv.done); step++ {
		if len(c2s) > 0 {
			nextS2C := s2c[:0]
			for _, pkt := range c2s {
				if !isDTLSRecord(pkt) {
					t.Fatalf("client emitted non-DTLS record at step %d", step)
				}
				replies, err := srv.handle("127.0.0.1:40000", pkt)
				if err != nil {
					t.Fatalf("server handle step %d: %v", step, err)
				}
				nextS2C = append(nextS2C, replies...)
			}
			c2s = nil
			s2c = nextS2C
		}
		if len(s2c) > 0 {
			nextC2S := c2s[:0]
			for _, pkt := range s2c {
				if !isDTLSRecord(pkt) {
					t.Fatalf("server emitted non-DTLS record at step %d", step)
				}
				replies, err := cli.handle(pkt)
				if err != nil {
					t.Fatalf("client handle step %d: %v", step, err)
				}
				nextC2S = append(nextC2S, replies...)
			}
			s2c = nil
			c2s = nextC2S
		}
	}

	if !cli.done || !srv.done {
		t.Fatalf("handshake incomplete: cli.done=%v srv.done=%v", cli.done, srv.done)
	}
	if cli.keys == nil || srv.keys == nil {
		t.Fatal("missing exported SRTP keys")
	}

	// Confirm client tx decrypts cleanly with server rx and vice versa.
	var media rtpState
	media.init()
	var wire [2048]byte
	var dec [2048]byte

	msg := []byte("hello dtls-srtp zero-dep")
	wl := wrapRTP(wire[:], msg, &media, time.Now(), true, false, nil, cli.keys.tx)
	if wl <= 0 {
		t.Fatal("client wrapRTP failed")
	}
	n, ok := unwrapRTP(dec[:], wire[:wl], srv.keys.rx, &media.fragReasm, time.Now().UnixNano())
	if !ok || !bytes.Equal(dec[:n], msg) {
		t.Fatalf("server unwrapRTP mismatch: ok=%v got=%q", ok, dec[:n])
	}

	reply := []byte("pong from server")
	wl2 := wrapRTP(wire[:], reply, &media, time.Now(), true, false, nil, srv.keys.tx)
	if wl2 <= 0 {
		t.Fatal("server wrapRTP failed")
	}
	n2, ok2 := unwrapRTP(dec[:], wire[:wl2], cli.keys.rx, &media.fragReasm, time.Now().UnixNano())
	if !ok2 || !bytes.Equal(dec[:n2], reply) {
		t.Fatalf("client unwrapRTP mismatch: ok=%v got=%q", ok2, dec[:n2])
	}
}

type recordingPacketConn struct {
	net.PacketConn
	onWrite func(p []byte, addr net.Addr)
}

func (r *recordingPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if r.onWrite != nil {
		r.onWrite(p, addr)
	}
	return r.PacketConn.WriteTo(p, addr)
}

func TestLoopbackSmallLargeFragAndStrictDrop(t *testing.T) {
	secret := DeriveSTUNSecret("loopback-secret")
	wrongSecret := DeriveSTUNSecret("bad-secret")

	srvRaw, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen server: %v", err)
	}
	defer srvRaw.Close()

	var maxWireLen int
	cliRaw, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen client: %v", err)
	}
	defer cliRaw.Close()

	cliRec := &recordingPacketConn{
		PacketConn: cliRaw,
		onWrite: func(p []byte, _ net.Addr) {
			if len(p) > 0 && p[0] >= 0x80 && p[0] <= 0xBF && len(p) > maxWireLen {
				maxWireLen = len(p)
			}
		},
	}

	srv := WrapServerPacketConnWithConfig(srvRaw, ServerConfig{
		Strict:      true,
		STUNSecrets: []string{secret},
	})
	defer srv.Close()

	cli := WrapClientPacketConnWithConfig(cliRec, ClientConfig{
		STUNSecret: secret,
	})
	defer cli.Close()

	// Send an unauthenticated STUN probe and a raw QUIC-like packet from an unrelated socket.
	probe, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen probe: %v", err)
	}
	defer probe.Close()
	badSTUN, _ := buildSTUNBindingRequest("evil:0001", wrongSecret, 1, 2)
	_, _ = probe.WriteTo(badSTUN, srvRaw.LocalAddr())
	_, _ = probe.WriteTo([]byte{0xC3, 0x00, 0x00, 0x00, 0x01, 0x08, 0xAA, 0xBB}, srvRaw.LocalAddr())

	// Start server echo loop.
	errCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 2048)
		for i := 0; i < 2; i++ {
			n, addr, rerr := srv.ReadFrom(buf)
			if rerr != nil {
				errCh <- rerr
				return
			}
			if _, werr := srv.WriteTo(buf[:n], addr); werr != nil {
				errCh <- werr
				return
			}
		}
		errCh <- nil
	}()

	// Small packet (Opus path).
	small := []byte("small-opus-ping")
	if _, err := cli.WriteTo(small, srvRaw.LocalAddr()); err != nil {
		t.Fatalf("client WriteTo small: %v", err)
	}
	buf := make([]byte, 2048)
	_ = cli.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, _, err := cli.ReadFrom(buf)
	if err != nil {
		t.Fatalf("client ReadFrom small: %v", err)
	}
	if !bytes.Equal(buf[:n], small) {
		t.Fatalf("small mismatch: got %q want %q", buf[:n], small)
	}

	// Large packet (1250B, fragmented into 2 VP8 slices <689B on wire).
	large := make([]byte, 1250)
	for i := range large {
		large[i] = byte(i * 31)
	}
	if _, err := cli.WriteTo(large, srvRaw.LocalAddr()); err != nil {
		t.Fatalf("client WriteTo large: %v", err)
	}
	_ = cli.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, _, err = cli.ReadFrom(buf)
	if err != nil {
		t.Fatalf("client ReadFrom large: %v", err)
	}
	if !bytes.Equal(buf[:n], large) {
		t.Fatalf("large mismatch: got len %d want %d", n, len(large))
	}
	if maxWireLen >= 689 {
		t.Fatalf("expected fragmented SRTP wire length < 689B, got %dB", maxWireLen)
	}

	if err := <-errCh; err != nil {
		t.Fatalf("server echo error: %v", err)
	}

	// Strict mode must not have created a session for the probe socket.
	if _, ok := srv.sessions.Load(probe.LocalAddr().String()); ok {
		t.Fatal("probe socket leaked into server sessions")
	}
}

func TestPortHopMigrationAliasRedirect(t *testing.T) {
	secret := DeriveSTUNSecret("hop-secret")

	srvRaw, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen server: %v", err)
	}
	defer srvRaw.Close()

	oldRaw, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen old client: %v", err)
	}
	defer oldRaw.Close()

	newRaw, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen new client: %v", err)
	}
	defer newRaw.Close()

	srv := WrapServerPacketConnWithConfig(srvRaw, ServerConfig{
		Strict:      true,
		STUNSecrets: []string{secret},
	})
	defer srv.Close()

	cli := WrapClientPacketConnWithConfig(oldRaw, ClientConfig{
		STUNSecret: secret,
	})
	defer cli.Close()

	go func() {
		buf := make([]byte, 2048)
		for {
			if _, _, err := srv.ReadFrom(buf); err != nil {
				return
			}
		}
	}()

	if _, err := cli.WriteTo([]byte("initial"), srvRaw.LocalAddr()); err != nil {
		t.Fatalf("initial WriteTo: %v", err)
	}
	time.Sleep(50 * time.Millisecond)

	oldAddr := oldRaw.LocalAddr()
	newAddr := newRaw.LocalAddr()

	// Client hops to newRaw and sends an authenticated STUN Binding Request with the same iceUser.
	hopReq, _ := buildSTUNBindingRequest(cli.iceUser, secret, 2130706431, 0x9988776655443322)
	if _, err := newRaw.WriteTo(hopReq, srvRaw.LocalAddr()); err != nil {
		t.Fatalf("hop STUN write: %v", err)
	}
	_ = newRaw.SetReadDeadline(time.Now().Add(2 * time.Second))
	var stunBuf [512]byte
	if _, _, err := newRaw.ReadFrom(stunBuf[:]); err != nil {
		t.Fatalf("hop STUN response: %v", err)
	}

	// Server writes to oldAddr: must redirect to newAddr without error and without leaking an orphan session.
	payload := []byte("inflight-after-hop")
	if _, err := srv.WriteTo(payload, oldAddr); err != nil {
		t.Fatalf("WriteTo stale oldAddr returned error: %v", err)
	}
	if _, leaked := srv.sessions.Load(oldAddr.String()); leaked {
		t.Fatal("stale oldAddr leaked back into sessions")
	}

	_ = newRaw.SetReadDeadline(time.Now().Add(2 * time.Second))
	var rawWire [2048]byte
	wn, _, err := newRaw.ReadFrom(rawWire[:])
	if err != nil {
		t.Fatalf("newAddr did not receive redirected packet: %v", err)
	}
	var dec [2048]byte
	n, ok := unwrapRTP(dec[:], rawWire[:wn], cli.keys.Load().rx, &cli.media.fragReasm, time.Now().UnixNano())
	if !ok || !bytes.Equal(dec[:n], payload) {
		t.Fatalf("redirected packet mismatch: ok=%v got=%q want=%q", ok, dec[:n], payload)
	}

	// Unknown address in strict mode drops silently with no error and no orphan session.
	ghost := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 59999}
	if _, err := srv.WriteTo([]byte("ghost"), ghost); err != nil {
		t.Fatalf("WriteTo ghost returned error: %v", err)
	}
	if _, leaked := srv.sessions.Load(ghost.String()); leaked {
		t.Fatal("ghost addr leaked into sessions")
	}
	_ = newAddr
}

func TestClientOpusKeepaliveWhenIdle(t *testing.T) {
	secret := DeriveSTUNSecret("ka-secret")
	srvRaw, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen server: %v", err)
	}
	defer srvRaw.Close()

	cliRaw, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen client: %v", err)
	}
	defer cliRaw.Close()

	var opusCount atomic.Int32
	cliRec := &recordingPacketConn{
		PacketConn: cliRaw,
		onWrite: func(p []byte, _ net.Addr) {
			if len(p) > 2 && p[0] >= 0x80 && p[0] <= 0xBF && (p[1]&0x7F) == PayloadTypeOpus {
				opusCount.Add(1)
			}
		},
	}

	srv := WrapServerPacketConnWithConfig(srvRaw, ServerConfig{
		Strict:      true,
		STUNSecrets: []string{secret},
	})
	defer srv.Close()

	cli := WrapClientPacketConnWithConfig(cliRec, ClientConfig{
		STUNSecret: secret,
	})
	defer cli.Close()

	go func() {
		buf := make([]byte, 2048)
		for {
			if _, _, err := srv.ReadFrom(buf); err != nil {
				return
			}
		}
	}()

	if _, err := cli.WriteTo([]byte("ping"), srvRaw.LocalAddr()); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	// Wait long enough for at least 2 idle 20ms Opus keepalives.
	time.Sleep(100 * time.Millisecond)
	_ = cli.Close()
	if got := opusCount.Load(); got < 2 {
		t.Fatalf("expected idle Opus keepalives (>=2), got %d", got)
	}
}

func TestConcurrentReadFromBeforeWriteTo(t *testing.T) {
	secret := DeriveSTUNSecret("concurrent-repro")
	srvRaw, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen server: %v", err)
	}
	defer srvRaw.Close()

	cliRaw, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen client: %v", err)
	}
	defer cliRaw.Close()

	srv := WrapServerPacketConnWithConfig(srvRaw, ServerConfig{
		Strict:      true,
		STUNSecrets: []string{secret},
	})
	defer srv.Close()

	cli := WrapClientPacketConnWithConfig(cliRaw, ClientConfig{
		STUNSecret: secret,
	})
	defer cli.Close()

	srvErr := make(chan error, 1)
	go func() {
		buf := make([]byte, 2048)
		n, addr, err := srv.ReadFrom(buf)
		if err != nil {
			srvErr <- err
			return
		}
		if _, err := srv.WriteTo(buf[:n], addr); err != nil {
			srvErr <- err
			return
		}
		srvErr <- nil
	}()

	// Start client ReadFrom BEFORE WriteTo, mirroring quic-go inside mihomo.
	cliGot := make(chan string, 1)
	cliErr := make(chan error, 1)
	go func() {
		buf := make([]byte, 2048)
		n, _, err := cli.ReadFrom(buf)
		if err != nil {
			cliErr <- err
			return
		}
		cliGot <- string(buf[:n])
	}()

	time.Sleep(30 * time.Millisecond)

	if _, err := cli.WriteTo([]byte("mihomo-3735"), srvRaw.LocalAddr()); err != nil {
		t.Fatalf("WriteTo failed: %v", err)
	}

	select {
	case err := <-srvErr:
		if err != nil {
			t.Fatalf("server error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("server timed out waiting for data")
	}

	select {
	case got := <-cliGot:
		if got != "mihomo-3735" {
			t.Fatalf("unexpected echo payload: %q", got)
		}
	case err := <-cliErr:
		t.Fatalf("client ReadFrom error: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("client ReadFrom timed out waiting for echo")
	}
}
