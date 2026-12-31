package tsubasa

import (
	"bytes"
	"context"
	"crypto/cipher"
	"net"
	"time"

	"github.com/metacubex/mlkem"
)

const (
	helloTail   = 64
	earlyHeader = quicLongBaseSize + quicCIDSize + quicLengthSize
	// Initial packets have one CID, a one-byte token length and a one-byte packet number by default.
	initialOverhead = quicLongBaseSize + quicCIDSize + 1 + quicLengthSize + 1 + gcmTagSize

	maxInitials    = 1024
	maxInitialHeld = 8
	maxInitialSize = 1500 // limit retained fragments, not the site's reply
	initialLife    = 2 * handshakeTimeout
	initialResend  = 100 * time.Millisecond
)

func earlyQUIC(b []byte) bool {
	if len(b) <= earlyHeader || b[0]&quicLongTypeMask != earlyPacket || be.Uint32(b[1:]) != quicVersion {
		return false
	}
	r := cursor{b: b[quicVersionHeaderSize:]}
	return len(r.vector8()) == quicCIDSize && r.u8() == 0 && r.u16() == quicTwoBytePrefix|(len(b)-earlyHeader)
}

type quicRequest struct {
	created, sentAt time.Time
	identity        *credentials
	stream          *cryptoStream
	budget          int64
	count           int
	answer          [][]byte
	pending         [][]byte
}

// Prefer unanswered flights for eviction. Even a cache full of replies
// must leave room for a new handshake.
func (s *Server) sweepInitials(now time.Time, makeRoom bool) {
	var oldest, unanswered string
	for key, r := range s.initials {
		if now.Sub(r.created) >= initialLife {
			delete(s.initials, key)
		} else if makeRoom {
			if oldest == "" || r.created.Before(s.initials[oldest].created) {
				oldest = key
			}
			if len(r.answer) == 0 && (unanswered == "" || r.created.Before(s.initials[unanswered].created)) {
				unanswered = key
			}
		}
	}
	if makeRoom && len(s.initials) >= maxInitials {
		if unanswered != "" {
			oldest = unanswered
		}
		delete(s.initials, oldest)
	}
	for id, at := range s.issued {
		if now.Sub(at) >= initialLife {
			delete(s.issued, id)
		}
	}
}

func (r *quicRequest) reply(now time.Time) [][]byte {
	if !r.sentAt.IsZero() && now.Sub(r.sentAt) < initialResend {
		return nil
	}
	n := 0
	for _, d := range r.answer {
		if int64(len(d)) > r.budget {
			break
		}
		r.budget -= int64(len(d))
		n++
	}
	if n > 0 {
		r.sentAt = now
	}
	return r.answer[:n]
}

func longIDs(b []byte) (dcid, scid []byte, ok bool) {
	if len(b) < quicLongBaseSize || b[0]&quicLongBit == 0 {
		return nil, nil, false
	}
	r := cursor{b: b[quicVersionHeaderSize:]}
	dcid, scid = r.vector8(), r.vector8()
	return dcid, scid, !r.bad
}

func (k *credentials) handshakeHP(client, server []byte) cipher.Block {
	return block(expand(k.psk, "tsubasa handshake hp|", 16, client, server))
}

func (e *endpoint) handleInitial(b []byte, addr net.Addr) {
	dcid, scid, ok := longIDs(b)
	if !ok {
		e.forwardSite(addr, "", false, b)
		return
	}
	p, ok := parseLong(b)
	initial := ok && p.kind == initialPacket
	key := addr.String() + "\x00" + string(dcid)
	e.handshakeMu.Lock()
	now := time.Now()
	// Client ACKs and Finished packets use the ID we just issued.
	if e.closing || len(dcid) == quicCIDSize && now.Sub(e.issued[[quicCIDSize]byte(dcid)]) < initialLife {
		e.handshakeMu.Unlock()
		return
	}
	search := e.trials.allow(trialInitial, now)
	allowed := search || e.accepts(e.known[addrPort(addr)])
	if !initial || !allowed {
		r := e.initials[key]
		ours := r != nil && r.identity != nil && now.Sub(r.created) < initialLife
		e.handshakeMu.Unlock()
		if ours && (initial || earlyQUIC(b)) {
			return
		}
		// Smaller packets and unexamined Initials can only continue a flow.
		start := allowed && len(b) >= quicMinInitialSize && len(dcid) <= quicMaxCIDSize && len(scid) <= quicMaxCIDSize
		e.forwardSite(addr, "", start, b)
		return
	}
	result := e.offerInitial(key, p, b, addr, now, search)
	// Include reassembly, failed or refused hellos and incomplete flights.
	// A cached answer is cheap even when the resend timer suppresses it.
	if r := e.initials[key]; search && (r == nil || len(r.answer) == 0) {
		e.trials.charge(trialInitial, now, time.Now())
	}
	e.handshakeMu.Unlock()
	if result.refused != nil {
		e.notifyRefusal(result.refused, addr)
		return
	}
	if len(result.forward) > 0 {
		e.forwardSite(addr, result.name, true, result.forward...)
		return
	}
	for _, d := range result.reply {
		if _, err := e.pc.WriteTo(d, addr); err != nil {
			break
		}
	}
}

type initialResult struct {
	reply   [][]byte
	forward [][]byte
	name    string
	refused *credentials
}

// offerInitial runs under handshakeMu. Once a flight is classified, repeats
// go to the same destination without another key search.
func (e *endpoint) offerInitial(key string, p longPacket, b []byte, addr net.Addr, now time.Time, search bool) initialResult {
	r := e.initials[key]
	if r != nil && now.Sub(r.created) >= initialLife {
		delete(e.initials, key)
		r = nil
	}
	if r == nil {
		if len(e.initials) >= maxInitials {
			e.sweepInitials(now, true)
		}
		r = &quicRequest{created: now, stream: new(cryptoStream)}
		e.initials[key] = r
	}
	r.budget += 3 * int64(len(b))
	if r.identity != nil {
		if !e.accepts(r.identity) {
			return initialResult{}
		}
		return initialResult{reply: r.reply(now)}
	}
	if r.stream == nil {
		return initialResult{forward: [][]byte{b}}
	}
	hello, incomplete := r.collect(p, b)
	if incomplete {
		if e.config.DialLookSite != nil {
			// Bound retained input without mistaking a large authenticated
			// datagram for a visitor's handshake.
			if len(b) > maxInitialSize {
				delete(e.initials, key)
				return initialResult{}
			}
			r.pending = append(r.pending, bytes.Clone(b))
		}
		return initialResult{}
	}
	client, valid := parseTLSHello(hello, false)
	if valid && len(p.dcid) == quicCIDSize && len(p.scid) == 0 {
		ek, pub := client.share[:mlkem.EncapsulationKeySize768], client.share[mlkem.EncapsulationKeySize768:]
		aad := append(bytes.Clone(pub), ek...)
		var payload []byte
		try := func(k *credentials) bool {
			var err error
			payload, err = decryptHello(k.handshakeKey(pub, nil, true), client.payload, aad)
			return err == nil
		}
		from := addrPort(addr)
		keys := e.known[from]
		if !e.accepts(keys) || !try(keys) {
			if !search {
				// The previous key alone cannot rule out another credential.
				delete(e.initials, key)
				return initialResult{}
			}
			keys = e.searchKeys(from, keys, try)
		}
		// A refusal, replay or stale path can authenticate without earning
		// a reply. Never send these flights to the public site.
		if keys != nil {
			r.identity = keys
			var result initialResult
			if keys.refuse != "" {
				result.refused = keys
			} else {
				r.answer = e.answerQUIC(r, p, client, payload, addr, now)
				result.reply = r.reply(now)
			}
			r.stream, r.pending = nil, nil
			return result
		}
	}
	held := append(r.pending, b)
	r.stream, r.pending = nil, nil
	return initialResult{forward: held, name: client.name}
}

// Only an incomplete ClientHello is worth holding. A datagram can contain
// several Initial packets, all protected with the original destination ID.
func (r *quicRequest) collect(p longPacket, b []byte) (hello []byte, incomplete bool) {
	r.count++
	if r.count > maxInitialHeld {
		return nil, false
	}
	keys := initialSecret(p.dcid, true)
	for {
		frames, pn, ok := keys.open(p)
		if !ok || !r.stream.frames(frames, pn) {
			return nil, false
		}
		b = b[len(p.data):]
		if len(b) == 0 {
			break
		}
		p, ok = parseLong(b)
		if !ok || p.kind != initialPacket {
			return nil, false
		}
	}
	s := r.stream
	if s.contiguous > 0 && s.data[0] != tlsClientHello {
		return nil, false
	}
	hello, missing := s.hello()
	if s.contiguous < tlsHandshakeHeaderSize || missing != 0 {
		return nil, true
	}
	if len(hello) != s.contiguous {
		return nil, false
	}
	return hello, false
}

func (e *endpoint) answerQUIC(request *quicRequest, p longPacket, ch tlsHello, payload []byte, addr net.Addr, started time.Time) [][]byte {
	keys := request.identity
	ek, pub := ch.share[:mlkem.EncapsulationKeySize768], ch.share[mlkem.EncapsulationKeySize768:]
	h, err := parseHello(payload, false)
	if err != errVersion && (err != nil || h.caps&capStream == 0) {
		return nil
	}
	if !e.reserve(pub, time.Now()) {
		return nil
	}
	if !e.accepts(keys) {
		return nil
	}
	id, path := e.sessionID(), byte(0)
	back := len(h.path) == joinPathSize+1 && h.path[joinPathSize] == joinReturning
	var previous *session
	if h.path != nil {
		if !back && len(h.path) != joinPathSize || h.path[sessionIDSize] >= maxPaths {
			return nil
		}
		id, path = be.Uint32(h.path), h.path[sessionIDSize]
		previous = e.lookup(id, quic)
		if previous != nil && previous.identity != keys {
			previous = nil
		}
		if !back && previous == nil {
			return nil
		}
	}
	var resp *response
	if err == errVersion {
		resp = keys.refusal(quic, pub)
	} else {
		resp, err = keys.respond(quic, pub, ek, h, id, e.config.capabilities()|capBack)
		if err != nil {
			return nil
		}
		if h.path == nil && h.caps&capElsewhere != 0 {
			first := addrPort(e.pc.LocalAddr()).Port()
			if ports := e.ports(first); len(ports) > 1 && ports[0] == first {
				resp.fields.spare = ports[1:]
			}
		}
	}
	cid := keys.connectionID(id, path)
	if back {
		cid = keys.flowID(id, path, expand(keys.psk, "tsubasa quic flow|", quicFlowSize, pub))
		resp.fields.here = []byte{joinMissing}
		if previous != nil {
			previous.mu.Lock()
			if previous.closed == nil && previous.wire.id == id {
				resp.fields.here[0] = joinPresent
				previous.rememberReturn(path, addrPort(addr))
			}
			previous.mu.Unlock()
		}
	}
	flight := e.serverFlight(keys, p, ch, request.stream.ack(), cid[:], resp)
	if len(flight) > 0 {
		e.issued[cid] = started
	}
	if len(flight) > 0 && resp.wire != nil {
		if h.path == nil {
			previous = e.start(resp.wire, addr)
		}
		if previous != nil && ch.name != "" && e.config.autoLookSite() {
			e.mu.Lock()
			if previous.sites[path] != ch.name {
				previous.sites[path] = ch.name
				e.refreshSites()
			}
			e.mu.Unlock()
		}
	}
	return flight
}

// Split at different CRYPTO offsets and change packet numbers on retry.
// Neither datagram alone reveals a complete ClientHello.
type quicResponse struct {
	stream  cryptoStream
	flights []longPacket
}

func (q *quicResponse) add(k initialKeys, b []byte) {
	for len(b) > 0 {
		p, ok := parseLong(b)
		if !ok {
			return
		}
		b = b[len(p.data):]
		if len(p.dcid) != 0 {
			continue
		}
		switch p.kind {
		case initialPacket:
			if frames, pn, ok := k.open(p); ok {
				q.stream.frames(frames, pn)
			}
		case handshakeLong:
			if len(p.data)-p.pnOffset < quicMaxPNSize+helloTail+minSealedHello {
				continue
			}
			if len(q.flights) >= 8 {
				q.flights = q.flights[1:]
			}
			p.data = bytes.Clone(p.data)
			p.scid = bytes.Clone(p.scid)
			q.flights = append(q.flights, p)
		}
	}
}

func (x *clientExchange) quicReply(q *quicResponse) (*wire, longPacket, cipher.Block, int, error) {
	start, missing := q.stream.hello()
	if len(start) < tlsHandshakeHeaderSize || missing > helloTail || start[0] != tlsServerHello {
		return nil, longPacket{}, nil, 0, nil
	}
	pub := x.priv.PublicKey().Bytes()
	mask := expand(x.psk, "tsubasa hello tail|", helloTail, pub)
	for _, p := range q.flights {
		hello := bytes.Clone(start)
		for i := helloTail - missing; i < helloTail; i++ {
			hello = append(hello, p.data[len(p.data)-helloTail+i]^mask[i])
		}
		server, ok := parseTLSHello(hello, true)
		if !ok {
			continue
		}
		ct, peer := server.share[:mlkem.CiphertextSize768], server.share[mlkem.CiphertextSize768:]
		hp := x.handshakeHP(pub, peer)
		header, pn := p.unmask(hp)
		if pn != 0 || header[0]&quicPNMask != quicMaxPNSize-1 {
			continue
		}
		payload := p.data[len(header) : len(p.data)-helloTail]
		aad := append(append([]byte(nil), peer...), ct...)
		h, err := openHello(x.handshakeKey(pub, peer, true), payload, aad, true)
		if err == errVersion {
			return nil, p, nil, 0, err
		}
		if err != nil {
			continue
		}
		w, err := x.finish(h, peer, ct)
		return w, p, hp, server.suite, err
	}
	return nil, longPacket{}, nil, 0, nil
}

const quicRetry = 300 * time.Millisecond

type quicFlight struct {
	x                  *clientExchange
	dcid, token, hello []byte
	client, server     initialKeys
	reply              quicResponse
	number             uint64
	front              int
}

func (x *clientExchange) newFlight(name string) (*quicFlight, error) {
	hello, err := x.clientHello(name)
	if err != nil {
		return nil, err
	}
	dcid := randomBytes(quicCIDSize)
	f := &quicFlight{x: x, number: 1, front: 55 + int(randomBytes(1)[0]&31), dcid: dcid, hello: hello, client: initialSecret(dcid, true), server: initialSecret(dcid, false)}
	if x.returning {
		_, size := returnLengths(name)
		f.token = randomBytes(size)
	}
	return f, nil
}

func (f *quicFlight) early(b []byte) []byte {
	body := b[quicClientHeaderSize:]
	p := be.AppendUint32([]byte{earlyPacket | b[0]&quicLongProtected}, quicVersion)
	p = append(append(p, quicCIDSize), f.dcid...)
	p = be.AppendUint16(append(p, 0), quicTwoBytePrefix|uint16(len(body)))
	return append(p, body...)
}

func (f *quicFlight) send(conn dialedSocket) error {
	initial := f.number == 1
	room := initialSize - initialOverhead - len(f.token)
	if len(f.token) >= quicSmallLimit {
		room--
	}
	for _, parts := range f.initialParts(room) {
		space := room
		if f.number == 2 {
			space--
		}
		frames := f.scatter(parts, space)
		p := f.client.sealSize(f.dcid, nil, f.token, f.number, frames, initialSize)
		if p == nil {
			return errMalformed
		}
		if _, err := conn.WriteTo(p, conn.remote); err != nil {
			return err
		}
		f.number++
	}
	if initial && f.x.returning && len(f.x.join) == 0 {
		early := f.early(randomBytes(quicClientHeaderSize + 58 + int(randomBytes(1)[0]&7)))
		_, err := conn.WriteTo(early, conn.remote)
		return err
	}
	return nil
}

func (f *quicFlight) receive(conn dialedSocket, b []byte) (*wire, error) {
	f.reply.add(f.server, b)
	w, p, hp, suite, err := f.x.quicReply(&f.reply)
	if err != nil || w == nil {
		return nil, err
	}
	ack := f.reply.stream.ack()
	finished := 73
	if suite == tlsAES256GCM {
		finished += 16
	}
	if f.x.returning {
		fin := quicHandshakePacket(hp, p.scid, nil, 0, randomBytes(finished+5-quicHandshakeHeader))
		initial := f.client.sealSize(p.scid, nil, f.token, f.number, ack, initialSize-len(fin))
		if _, err := conn.WriteTo(append(initial, fin...), conn.remote); err != nil {
			return nil, err
		}
	} else {
		if _, err := conn.WriteTo(f.client.seal(p.scid, nil, f.number, ack), conn.remote); err != nil {
			return nil, err
		}
		for i, size := range []int{39, finished} {
			packet := quicHandshakePacket(hp, p.scid, nil, uint32(i), randomBytes(size-quicHandshakeHeader))
			if _, err := conn.WriteTo(packet, conn.remote); err != nil {
				return nil, err
			}
		}
	}
	return w, nil
}

// Older peers may not answer a path join. Only that exchange has a
// limited reply window after which we can keep using the same socket.
func (x *clientExchange) quicHandshake(ctx context.Context, conn dialedSocket, name string, invited *invitation, joinWait time.Duration) (*wire, error) {
	f, err := x.newFlight(name)
	if err != nil {
		return nil, err
	}
	b := make([]byte, maxPacketSize)
	var end time.Time
	for delay := quicRetry; ctx.Err() == nil; delay *= 2 {
		if err := f.send(conn); err != nil {
			return nil, err
		}
		now := time.Now()
		if invited != nil {
			delay = invited.delay(now)
		}
		if joinWait > 0 && end.IsZero() {
			end = now.Add(joinWait)
		}
		retry := earlier(now.Add(delay), end)
		if !now.Before(retry) {
			break
		}
		if err := conn.SetReadDeadline(retry); err != nil {
			return nil, err
		}
		for {
			n, _, err := conn.ReadFrom(b)
			if err != nil {
				if timeout(err) {
					break
				}
				return nil, err
			}
			w, err := f.receive(conn, b[:n])
			if err != nil {
				return nil, err
			}
			if w != nil {
				return w, conn.SetReadDeadline(time.Time{})
			}
		}
		if !end.IsZero() && !time.Now().Before(end) {
			break
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nil, conn.SetReadDeadline(time.Time{})
}
