package tsubasa

import (
	"bytes"
	"encoding/hex"
	"strconv"
	"testing"
	"time"

	"github.com/metacubex/mlkem"
)

func TestNativeHandshake(t *testing.T) {
	keys := testCredentials()
	for _, tc := range []struct {
		mode   wireMode
		thirds bool
	}{
		{raw, false}, {obfuscated, false}, {tlsPrefix, false},
		{raw, true}, {obfuscated, true}, {tlsPrefix, true},
	} {
		mode, thirds := tc.mode, tc.thirds
		x, err := keys.initiateNative(mode, capabilities, thirds)
		if err != nil {
			t.Fatal(err)
		}
		flight := x.flight()
		if thirds && (len(flight) < 9 || len(flight) > 11) {
			t.Fatal("unexpected thirds flight", len(flight))
		}
		var input pieces
		var offer hello
		var clientPub []byte
		for i, b := range flight {
			if (len(b) > maxHello+longPrefixSize) != thirds || len(b) >= thirdsSize {
				t.Fatal("unexpected handshake size", len(b))
			}
			if i == 0 || i == 3 {
				continue
			}
			got, pub, h, err := keys.nativeRequest(b)
			if err != nil || got != mode || !input.collect(h.piece, mlkem.EncapsulationKeySize768) {
				t.Fatalf("unexpected piece %d, mode %d: %v", i, got, err)
			}
			if input.collect(h.piece, mlkem.EncapsulationKeySize768) {
				t.Fatal("duplicate accepted")
			}
			if thirds && i == 1 {
				plain := h.payload(0)
				if _, err := parseHello(plain[:len(plain)-1], false); err == nil {
					t.Fatal("accepted a truncated long piece")
				}
			}
			offer, clientPub = h, pub
		}
		ek := input.join(mlkem.EncapsulationKeySize768)
		if !bytes.Equal(x.ek, ek) {
			t.Fatal("missing encapsulation key")
		}
		resp, err := keys.respond(mode, clientPub, ek, offer, 42, capabilities)
		if err != nil {
			t.Fatal(err)
		}
		var client *wire
		parts := splitSymbols(resp.ct, len(input.data))
		for i := len(parts) + 4; i >= 0; i-- {
			if i == 7 || i == 4 {
				continue
			}
			p := handshakePacket(resp.aead, resp.pub, resp.fields, parts, i)
			client, err = x.readReply(keys.wrapLong(mode, p))
			if err != nil {
				t.Fatal(err)
			}
			if client != nil {
				break
			}
		}
		if client == nil || client.id != 42 || client.keys.phase != phaseBit || client.chain != nil {
			t.Fatal("no hybrid session")
		}
		checkTraffic(t, client, resp.wire)
	}
}

func checkTraffic(t *testing.T, a, b *wire) {
	t.Helper()
	for _, w := range []*wire{a, b} {
		peer := a
		if w == a {
			peer = b
		}
		var packet []byte
		var err error
		for _, seq := range []uint64{0, 1, 1 << 23, 1<<24 - 1, 1 << 24, 1<<24 + 2, 1<<24 + 1} {
			w.keys.seq[0].Store(seq)
			body := []byte{frameKeepalive, 0, 0}
			packet, err = w.sealOn(packet, 0, body)
			if err != nil {
				t.Fatal(err)
			}
			if len(packet) != len(body)+w.overhead() {
				t.Fatal("wrong overhead")
			}
			bad := bytes.Clone(packet)
			bad[len(bad)-1] ^= 1
			if p, _, _, _ := peer.open(bad); p != nil {
				t.Fatal("bad tag accepted")
			}
			p, path, n, fresh := peer.open(packet)
			if !bytes.Equal(p, body) || n != seq || path != 0 || fresh != (seq != 1<<24+1) {
				t.Fatalf("mode=%d seq=%d got=%d fresh=%v", w.mode, seq, n, fresh)
			}
			if p, _, _, _ := peer.open(packet); p != nil {
				t.Fatal("replay accepted")
			}
		}
	}
}

func TestHandshakePorts(t *testing.T) {
	h := hello{id: 42, versions: []byte{wireVersion}, caps: capElsewhere, spare: []uint16{15301, 15301, 0, 15302}}
	got, err := parseHello(h.payload(64), true)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.spare) != 2 || got.spare[0] != 15301 || got.spare[1] != 15302 {
		t.Fatal("unexpected spare ports", got.spare)
	}
}

func TestTrafficKeys(t *testing.T) {
	keys := testCredentials()
	for _, mode := range []wireMode{raw, obfuscated, tlsPrefix, quic} {
		for _, caps := range []uint64{0, capShort} {
			client := &wire{credentials: keys, id: 123, caps: caps, client: true, mode: mode, keys: trafficKeys(keys.psk, nil, false, true)}
			server := &wire{credentials: keys, id: 123, caps: caps, mode: mode, keys: trafficKeys(keys.psk, nil, false, false)}
			checkTraffic(t, client, server)
		}
	}
}

func TestInitialKeys(t *testing.T) {
	// RFC 9001 Appendix A.2
	dcid, _ := hex.DecodeString("8394c8f03e515708")
	k := initialSecret(dcid, true)
	if hex.EncodeToString(k.iv[:]) != "fa044b2f42a3fd3b46fb255c" {
		t.Fatalf("incorrect QUIC IV: %x", k.iv)
	}
	original := randomBytes(1024)
	sealed := k.seal(dcid, nil, 1, cryptoFrame(nil, 0, original))
	packet, ok := parseLong(sealed)
	if !ok {
		t.Fatal("invalid Initial")
	}
	frames, pn, ok := k.open(packet)
	var stream cryptoStream
	if !ok || pn != 1 || !stream.frames(frames, pn) || !bytes.Equal(stream.data[:stream.contiguous], original) {
		t.Fatal("Initial round trip")
	}
	sealed[len(sealed)-1] ^= 1
	if _, _, ok := k.open(packet); ok {
		t.Fatal("accepted altered Initial")
	}
}

func TestInitialRetransmit(t *testing.T) {
	now := time.Now()
	r := quicRequest{answer: [][]byte{{1}, {2}}, budget: 3}
	if len(r.reply(now)) != 2 || len(r.reply(now.Add(99*time.Millisecond))) != 0 {
		t.Fatal("repeated a handshake too soon")
	}
	if got := r.reply(now.Add(100 * time.Millisecond)); len(got) != 1 || got[0][0] != 1 || r.budget != 0 {
		t.Fatal("retransmit did not respect the remaining amplification budget")
	}
	s := &Server{initials: make(map[string]*quicRequest)}
	for i := 0; i < maxInitials; i++ {
		s.initials[strconv.Itoa(i)] = &quicRequest{created: now, answer: r.answer}
	}
	s.initials["0"].created = now.Add(-time.Second)
	s.initials["1"].answer = nil
	s.sweepInitials(now, true)
	if len(s.initials) != maxInitials-1 || s.initials["1"] != nil {
		t.Fatal("discarded a reply before an unanswered flight")
	}
	s.initials["1"] = &quicRequest{created: now, answer: r.answer}
	s.sweepInitials(now, true)
	if len(s.initials) != maxInitials-1 || s.initials["0"] != nil {
		t.Fatal("full cache did not retire the oldest reply")
	}
}

func TestStreamParity(t *testing.T) {
	for _, whole := range []bool{true, false} {
		var bodies [][]byte
		for i := 0; i < 7; i++ {
			body := appendInts(nil, uint64(i+1), uint64(i))
			body = append(body, dataFrame(1, uint64(i), []byte{byte(i)}, false)...)
			body = append(body, streamMember, byte(i), byte(i))
			bodies = append(bodies, body)
		}
		var rx receiver
		received := make(map[byte]int)
		take := func(b []byte) {
			p, ok := parseStreamPacket(b)
			if !ok {
				t.Fatalf("bad packet %x", b)
			}
			for _, f := range rx.accept(p, time.Now()) {
				received[f.data[0]]++
			}
		}
		for i := 0; i < 6; i++ {
			src := bodies
			kind := byte(streamLastRepair | repairWhole)
			// v313.34 can switch an outstanding stripe to halves when
			// full-size packets are lost in a burst.
			if !whole && i > 0 {
				src = halves(src)
				kind = streamLastRepair
			}
			repair := encodeRepair(src, repairSeed(0, i), false)
			p := []byte{byte(8 + i), byte(7 + i), kind, 0, 0, byte(7 + i), 0, 6, 6, 0, byte(i)}
			take(append(p, repair...))
		}
		for _, i := range []int{6, 0, 2, 3, 5, 0, 2} {
			take(bodies[i])
		}
		if len(received) != 7 || rx.next != 14 {
			t.Fatal(received, rx.next)
		}
		for _, n := range received {
			if n != 1 {
				t.Fatal("duplicate delivery")
			}
		}
		p, ok := parseStreamPacket(rx.report(time.Now(), capabilities, 1400))
		if !ok || p.ack == nil || p.ack.next != 14 || !p.ack.stripes[0].whole {
			t.Fatal("invalid report")
		}
	}
}

func TestSiteValidation(t *testing.T) {
	initial := func(dcid, scid []byte) []byte {
		b := longHeader(initialPacket, dcid, scid, initialSize, 1)
		return append(b, make([]byte, initialSize-len(b))...)
	}
	var path sitePath
	first, second := randomBytes(quicCIDSize), randomBytes(quicCIDSize)
	original := randomBytes(quicCIDSize)
	path.received(initial(original, nil))
	if !path.allow(initial(nil, original)) || !path.allow(initial(nil, first)) || !path.allow(initial(nil, second)) || path.allow([]byte{1}) {
		t.Fatal("amplification budget")
	}
	path.received(initial(original, nil))
	if path.validated {
		t.Fatal("original ID cannot validate the address")
	}
	path.received(initial(append(first, 1), nil))
	if path.validated {
		t.Fatal("long header matched only an ID prefix")
	}
	short := path
	short.received(append(append([]byte{quicFixedBit}, second...), 1))
	if !short.validated {
		t.Fatal("short header did not match the site ID")
	}
	path.received(initial(first, nil))
	if !path.validated || !path.allow(make([]byte, maxPacketSize)) {
		t.Fatal("lost first site connection ID")
	}

	var many sitePath
	for i := 0; i < 5; i++ {
		many.received(initial(bytes.Repeat([]byte{byte(i)}, quicCIDSize), nil))
	}
	many.allow(initial(nil, first))
	many.received(initial(first, nil))
	if many.validated || len(many.clientIDs) != 4 || len(many.serverIDs) != 0 {
		t.Fatal("learned a site ID after losing track of the visitor's IDs")
	}
	many = sitePath{}
	many.received(initial(original, nil))
	for i := 0; i < 5; i++ {
		many.allow(initial(nil, bytes.Repeat([]byte{byte(i)}, quicCIDSize)))
	}
	many.received(initial(bytes.Repeat([]byte{4}, quicCIDSize), nil))
	if many.validated || len(many.serverIDs) != 4 {
		t.Fatal("accepted more than four site IDs")
	}

	// A short site ID alone is insufficient. A Handshake can follow
	// another packet in the same datagram, including in QUIC v2.
	id := first[:4]
	hs := longHeader(handshakeLong, id, nil, 64, 1)
	hs = hs[:cap(hs)]
	var visitor sitePath
	visitor.received(hs)
	if visitor.validated || !visitor.allow(initial(nil, id)[:64]) {
		t.Fatal("expected a reply before validation")
	}
	visitor.received(initial(id, nil))
	if visitor.validated {
		t.Fatal("short site ID validated a visitor")
	}
	over := visitor
	over.exceeded = true
	over.received(hs)
	if over.validated {
		t.Fatal("trusted a site that exceeded its budget")
	}
	v2 := visitor
	visitor.received(append(initial(id, nil), hs...))
	hs[0] = retryPacket // QUIC v2 Handshake
	be.PutUint32(hs[1:], quicVersion2)
	v2.received(hs)
	if !visitor.validated || !v2.validated {
		t.Fatal("missing Handshake validation for short site IDs")
	}
}

func TestTwoPhaseKEM(t *testing.T) {
	keys := testCredentials()
	x, err := keys.initiate(raw, capabilities)
	if err != nil {
		t.Fatal(err)
	}
	pub := x.priv.PublicKey().Bytes()
	resp, err := keys.respond(raw, pub, nil, requestFields(capabilities), 1234, capabilities)
	if err != nil {
		t.Fatal(err)
	}
	client, err := x.readReply(handshakePacket(resp.aead, resp.pub, resp.fields, nil, 0))
	if err != nil || client == nil || len(client.chain) == 0 {
		t.Fatal("classic handshake", err)
	}
	server := newSession(resp.wire, Config{MTU: DefaultMTU}, nil, nil)
	server.kem = &kemExchange{start: time.Now()}
	bad, err := client.seal([]byte{frameKeepalive})
	if err != nil || server.receive(bad, nil, nil) {
		t.Fatal("application packet before key exchange")
	}
	for i, p := range kemFlight(kemSplit(x.ek), kemPublicKey, false) {
		if i == 0 || i == 5 {
			continue
		}
		b, err := client.seal(p)
		if err != nil {
			t.Fatal(err)
		}
		server.receive(b, nil, nil)
	}
	if server.wire.keys.phase != phaseBit {
		t.Fatal("server did not finish KEM")
	}
	var back kemExchange
	var ct []byte
	for i := 0; len(server.out) > 0; i++ {
		reply := <-server.out
		if i == 3 || i == 5 || i == 7 {
			continue
		}
		b, _, _, _ := client.open(reply.data)
		if len(b) == 0 || b[0] != frameKEM {
			t.Fatal("invalid KEM reply")
		}
		ct = back.collect(b[1:], kemCiphertext, mlkem.CiphertextSize768)
		if ct != nil {
			break
		}
	}
	if !bytes.Equal(ct, bytes.Join(server.kem.reply, nil)[:mlkem.CiphertextSize768]) {
		t.Fatal("ciphertext was not recovered")
	}
	secret, err := x.kem.Decapsulate(ct)
	if err != nil {
		t.Fatal(err)
	}
	client.keys = upgrade(client.chain, secret, x.ek, ct, false, true)
	checkTraffic(t, client, resp.wire)
}

func TestHandshakeReplay(t *testing.T) {
	keys := testCredentials()
	srv := &Server{keys: keys, used: make(map[[x25519KeySize]byte]time.Time)}
	x, err := keys.initiateNative(tlsPrefix, capabilities, false)
	if err != nil {
		t.Fatal(err)
	}
	frame := x.flight()[0]
	mode, pub, _, err := keys.nativeRequest(frame)
	if err != nil || mode != tlsPrefix {
		t.Fatal(err)
	}
	now := time.Now()
	srv.trials.charge(trialInitial, now.Add(-trialBurst), now)
	if srv.trials.allow(trialInitial, now) || !srv.trials.allow(trialRaw, now) || !srv.trials.allow(trialMasked, now) {
		t.Fatal("failed Initial trials interfered with other handshakes")
	}
	if !srv.trials.allow(trialInitial, now.Add(time.Second)) {
		t.Fatal("handshake budget did not recover")
	}
	if !srv.reserve(pub, now) || srv.reserve(pub, now.Add(replayLifetime-time.Second)) || !srv.reserve(pub, now.Add(replayLifetime+time.Second)) {
		t.Fatal("incorrect handshake replay interval")
	}
	frame[len(frame)-1] ^= 1
	if _, _, _, err = keys.nativeRequest(frame); err == nil {
		t.Fatal("accepted damaged hello")
	}
	h := requestFields(capabilities).payload(64)
	be.PutUint64(h, uint64(now.Unix()-clockSkew-1))
	if _, err = parseHello(h, false); err == nil {
		t.Fatal("accepted outdated timestamp")
	}
	refusal := keys.refusal(mode, pub)
	reply := handshakePacket(refusal.aead, refusal.pub, refusal.fields, nil, 0)
	if w, err := x.readReply(keys.wrapLong(mode, reply)); w != nil || err != errVersion {
		t.Fatalf("invalid version refusal: %v", err)
	}
}

func TestInvalidInputs(t *testing.T) {
	for _, name := range []string{", ", "example.org,127.0.0.1", "a.example.org, b..example.org"} {
		cfg := Config{Password: testPassword, Look: "quic", LookName: name}
		if cfg.Validate() == nil {
			t.Errorf("accepted look-name %q", name)
		}
	}
	for _, addr := range []string{"", ":1", "example:0", "invalid name:80", "example:65536", "udp:bad", "[not:ip]:443", "[::1]:-1"} {
		if checkTarget(addr) == nil {
			t.Errorf("accepted %q", addr)
		}
	}
	for _, p := range [][]byte{nil, {0}, {0, 2, streamTally}, {1, 1, streamPing}, {1, 0, streamLast, 0}, {1, 0, streamLastRepair}, {1, 0, streamData, 0, 1, 0, 1}, {1, 0, streamOpen, 1, 255}} {
		if _, ok := parseStreamPacket(p); ok {
			t.Errorf("accepted truncated packet %x", p)
		}
	}
}
