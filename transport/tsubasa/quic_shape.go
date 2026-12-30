package tsubasa

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"

	"github.com/metacubex/mlkem"
	"github.com/metacubex/randv2"
)

const (
	serverHelloSize      = 58 + mlkem.CiphertextSize768 + x25519KeySize
	ticketExtension      = 6
	minInitialFrameBytes = 4 // leave room for padding in small Initial packets
	quicHandshakeHeader  = quicLongBaseSize + quicCIDSize + quicLengthSize + quicMaxPNSize
	minQUICReply         = quicHandshakeHeader + minSealedHello + 16 + helloTail // reserve 16 bytes for reply fields
)

// Only lengths and frame boundaries are retained from a site's response.
// Every packet, including padding and connection IDs, is generated locally.
type flightLayout [][]packetShape

type packetShape struct {
	kind      byte
	size      int
	ack, wide bool
	parts     []cryptoPart
}

type cryptoPart struct {
	offset, size int
}

func defaultLayout() flightLayout {
	return flightLayout{
		{{kind: initialPacket, size: initialSize, ack: true, parts: []cryptoPart{{0, serverHelloSize}}}},
		{{kind: handshakeLong, size: initialSize}},
	}
}

// The first Initial carrying CRYPTO has to stand on its own if the next
// one is lost. At most the masked tail can be recovered from the reply.
func (l flightLayout) normalize(hello int) bool {
	if len(l) == 0 || len(l) > 16 {
		return false
	}
	var first *packetShape
	offset, head := 0, 0
	exact, room := hello == serverHelloSize, false
	for _, d := range l {
		for i := range d {
			p := &d[i]
			if p.kind == handshakeLong {
				p.size = max(p.size, quicHandshakeHeader+aes.BlockSize)
				room = room || p.size >= minQUICReply
			}
			if len(p.parts) == 0 {
				continue
			}
			if first == nil {
				first = p
			}
			for _, part := range p.parts {
				exact = exact && part.offset == offset && part.size > 0
				offset += part.size
			}
			if p == first {
				head = offset
			}
		}
	}
	if first == nil || !room {
		return false
	}
	if !exact || offset != serverHelloSize || offset-head+ticketExtension > helloTail {
		for _, d := range l {
			for i := range d {
				d[i].parts = nil
			}
		}
		first.parts = []cryptoPart{{0, serverHelloSize}}
	}
	return true
}

// A ticket adds a PSK extension to the last CRYPTO fragment. Layouts
// are shared with other handshakes, so only copy the fragment list we edit.
func (p packetShape) withTicket() (packetShape, bool) {
	i := len(p.parts) - 1
	if i < 0 || p.parts[i].offset+p.parts[i].size != serverHelloSize {
		return p, false
	}
	p.parts = append([]cryptoPart(nil), p.parts...)
	p.parts[i].size += ticketExtension
	p.size += ticketExtension
	return p, true
}

// Retain the Initial packets through the ServerHello. Replace the rest of
// the flight with one Handshake and one short packet, coalesced if possible.
func (l flightLayout) resumed() flightLayout {
	const handshakeSize = 235
	// Reserve one backing array for all the Initials and the two packets
	// completing the handshake. Cap the slices at datagram boundaries.
	var count int
	for _, d := range l {
		for i := range d {
			if d[i].kind == initialPacket {
				count++
			}
		}
	}
	if count == 0 {
		return nil
	}
	out := make(flightLayout, 0, min(count, len(l))+1)
	packets := make([]packetShape, 0, count+2)
	for _, d := range l {
		var space int
		var complete bool
		for _, p := range d {
			space += p.size
			if p.kind == initialPacket {
				packet, last := p.withTicket()
				complete = complete || last
				packets = append(packets, packet)
				space -= packet.size
			}
		}
		n := len(packets)
		if n == 0 {
			continue
		}
		short := space - handshakeSize
		if !complete || short <= wireHeaderSize+aes.BlockSize {
			out = append(out, packets[:n:n])
			packets = packets[n:]
			if !complete {
				continue
			}
			short = 60 + randv2.IntN(320)
		}
		packets = append(packets, packetShape{kind: handshakeLong, size: handshakeSize},
			packetShape{kind: quicFixedBit, size: short})
		out = append(out, packets)
		break
	}
	return out
}

func (p packetShape) frames(ack, hello []byte) []byte {
	var b []byte
	if p.ack {
		b = append(b, ack...)
	}
	for _, part := range p.parts {
		data := hello[part.offset : part.offset+part.size]
		if p.wide && part.size < quicSmallLimit {
			b = appendQUIC(append(b, quicCrypto), uint64(part.offset))
			b = append(be.AppendUint16(b, quicTwoBytePrefix|uint16(part.size)), data...)
		} else {
			b = cryptoFrame(b, part.offset, data)
		}
	}
	if len(b) == 0 {
		return []byte{quicPing}
	}
	return b
}

func quicHandshakePacket(hp cipher.Block, dcid, scid []byte, number uint32, body []byte) []byte {
	b := longHeader(handshakeLong, dcid, scid, quicHandshakeHeader+len(body), quicMaxPNSize)
	at := len(b)
	b = append(be.AppendUint32(b, number), body...)
	protectLong(hp, b, at, quicMaxPNSize)
	return b
}

func (e *endpoint) serverFlight(identity *credentials, p longPacket, ch tlsHello, ack, cid []byte, resp *response) [][]byte {
	layout := defaultLayout()
	if observer := e.siteFor(ch.name); observer != nil {
		if samples := observer.layouts.Load(); samples != nil && len(*samples) > 0 {
			layout = (*samples)[randv2.IntN(len(*samples))]
		}
	}
	if ch.returns {
		layout = layout.resumed()
	}
	pub := ch.share[mlkem.EncapsulationKeySize768:]
	hello := ch.serverHello(resp)
	hp := identity.handshakeHP(pub, resp.pub)
	keys := initialSecret(p.dcid, false)
	var responseSent bool
	var out [][]byte
	var number uint64
	filler := uint32(1)
	for _, d := range layout {
		var datagram []byte
		for _, part := range d {
			var b []byte
			switch part.kind {
			case initialPacket:
				frames := part.frames(ack, hello)
				n := max(part.size, initialOverhead+max(minInitialFrameBytes, len(frames)))
				b = keys.sealSize(p.scid, cid, nil, number, frames, n)
				if b == nil {
					return nil
				}
				number++
			case handshakeLong:
				size := part.size - quicHandshakeHeader
				if !responseSent && part.size >= minQUICReply {
					body := identity.quicReplyBody(pub, hello, resp, size)
					if len(body) != size {
						return nil
					}
					b = quicHandshakePacket(hp, p.scid, cid, 0, body)
					responseSent = true
				} else {
					b = quicHandshakePacket(hp, p.scid, cid, filler, randomBytes(size))
					filler++
				}
			case quicFixedBit:
				b = randomBytes(part.size)
				b[0] = quicFixedBit | b[0]&quicShortProtected
			default:
				b = make([]byte, part.size)
			}
			datagram = append(datagram, b...)
		}
		out = append(out, datagram)
	}
	if !responseSent {
		return nil
	}
	return out
}

func (k *credentials) quicReplyBody(pub, hello []byte, resp *response, size int) []byte {
	fields := resp.fields
	space := size - helloTail - resp.aead.Overhead() - resp.aead.NonceSize()
	if len(fields.payload(0)) > space {
		fields.spare = nil
	}
	aad := append(append([]byte(nil), resp.pub...), resp.ct...)
	body := sealHello(resp.aead, fields, aad, size-helloTail)
	mask := expand(k.psk, "tsubasa hello tail|", helloTail, pub)
	for i, v := range hello[len(hello)-helloTail:] {
		body = append(body, mask[i]^v)
	}
	return body
}

func cryptoHeader(offset, size int) int {
	n := 3
	if offset >= quicSmallLimit {
		n++
	}
	if size >= quicSmallLimit {
		n++
	}
	return n
}

func (p cryptoPart) wireSize() int {
	return p.size + cryptoHeader(p.offset, p.size)
}

// The ends of a long hello travel together. Resends keep those boundaries
// and vary the smaller CRYPTO fragments, padding and PING placement.
func (f *quicFlight) initialParts(room int) [][]cryptoPart {
	n := len(f.hello)
	cost := cryptoHeader(n-1, n)
	var parts [][]cryptoPart
	start, end := 0, n
	if n > room-2*cost {
		count := (n + room - 1) / (room - cost)
		tail := (n+cost+count-1)/count - cost - f.front
		start, end = f.front, n-tail
		parts = append(parts, []cryptoPart{{0, start}, {end, tail}})
	}
	for start < end {
		space := room - cryptoHeader(start, end-start)
		if len(parts) == 1 {
			space--
		}
		size := min(space, end-start)
		parts = append(parts, []cryptoPart{{start, size}})
		start += size
	}
	return parts
}

func (f *quicFlight) scatter(parts []cryptoPart, room int) []byte {
	left := room
	for _, p := range parts {
		left -= p.wireSize()
	}
	if left > 0 {
		end := parts[len(parts)-1]
		bound := cryptoHeader(end.offset+end.size, end.offset+end.size-parts[0].offset)
		for tries := 2 + randv2.IntN(9); tries > 0 && left >= bound; tries-- {
			i := randv2.IntN(len(parts))
			p := parts[i]
			if p.size < 2 {
				continue
			}
			n := 1 + randv2.IntN(p.size-1)
			a, b := cryptoPart{p.offset, n}, cryptoPart{p.offset + n, p.size - n}
			left += p.wireSize() - a.wireSize() - b.wireSize()
			parts[i] = a
			parts = append(parts, b)
		}
	}
	frames := make([][]byte, 0, len(parts)+10)
	for _, p := range parts {
		frames = append(frames, cryptoFrame(nil, p.offset, f.hello[p.offset:p.offset+p.size]))
	}
	for n := min(left, 2+randv2.IntN(9)); n > 0; n-- {
		frames = append(frames, []byte{quicPing})
		left--
	}
	for n := len(frames); n > 0 && left > 0; n-- {
		pad := randv2.IntN(left + 1)
		frames = append(frames, make([]byte, pad))
		left -= pad
	}
	if left > 0 {
		frames = append(frames, make([]byte, left))
	}
	randv2.Shuffle(len(frames), func(i, j int) { frames[i], frames[j] = frames[j], frames[i] })
	return bytes.Join(frames, nil)
}
