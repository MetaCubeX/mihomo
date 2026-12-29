package session

import (
	"bytes"
	"encoding/binary"
	"sync"

	"github.com/metacubex/mihomo/transport/sudoku/tsudoku/sudoku"
)

// Native UDP (docs/protocol.md, "UDP"). A message travels in one datagram,
// or in up to 15 fragments when that datagram would exceed MaxPacket. The
// plaintext of a datagram is head(1) | body: head 0 means body is a whole
// message, otherwise head = count<<4 | index and body = id(2) | piece.
// Every datagram decodes on its own, so loss and reordering only cost the
// messages they touch.

// MaxPacket bounds datagrams so that they cross 1500-byte links
// unfragmented over either IP version.
const MaxPacket = 1400

const (
	maxFrags   = 15
	maxPending = 32 // messages awaiting fragments
	maxSpare   = 8  // partial messages kept for reuse
)

// Packets frames the messages of one native UDP session. Encode is safe
// for concurrent use; Decode is not, and may run alongside Encode.
type Packets struct {
	mu    sync.Mutex
	enc   *sudoku.DatagramEncoder
	room  int // plaintext bytes that fit one datagram
	id    uint16
	plain []byte
	out   []byte

	dec     *sudoku.Datagrams
	pending map[uint16]*partial
	spare   []*partial
	msg     []byte // the message last reassembled
	secret  []byte
}

// partial is a message awaiting fragments. Its buffers are reused.
type partial struct {
	parts [maxFrags][]byte
	have  uint16 // bit i: parts[i] arrived
	count int
}

// newPackets returns the packets of a session in direction tx and layout l.
// A client passes no down key yet: it learns it from the server hello.
func newPackets(k sudoku.Keys, tx sudoku.Dir, l sudoku.Layout, rate float64) *Packets {
	rate = min(max(rate, 0), 1)
	p := &Packets{
		enc: sudoku.NewDatagrams(k, tx, l).NewEncoder(rate),
		// Symbols per datagram, less the selector and 6 for alignment and
		// the padder's slack.
		room:    int(float64(MaxPacket/5*4-7) / (1 + rate)),
		pending: make(map[uint16]*partial),
	}
	if tx == sudoku.Down {
		p.dec = sudoku.NewDatagrams(k, sudoku.Up, l)
	}
	return p
}

// Encode passes the datagrams carrying msg to send, or drops msg if it
// needs more than 15.
func (p *Packets) Encode(msg []byte, send func([]byte) error) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if 1+len(msg) <= p.room {
		p.plain = append(append(p.plain[:0], 0), msg...)
		p.out = p.enc.Append(p.out[:0], p.plain)
		return send(p.out)
	}
	piece := p.room - 3
	n := (len(msg) + piece - 1) / piece
	if n > maxFrags {
		return nil
	}
	piece = (len(msg) + n - 1) / n // even out the fragments
	p.id++
	for i := 0; i < n; i++ {
		p.plain = append(p.plain[:0], byte(n<<4|i), byte(p.id>>8), byte(p.id))
		p.plain = append(p.plain, msg[i*piece:min((i+1)*piece, len(msg))]...)
		p.out = p.enc.Append(p.out[:0], p.plain)
		if err := send(p.out); err != nil {
			return err
		}
	}
	return nil
}

// Decode decodes datagram pkt in place. It reports a message when pkt
// completes one: a datagram may also be garbage, or one fragment of many.
// The message is valid until the next call.
func (p *Packets) Decode(pkt []byte) ([]byte, bool) {
	if p.dec == nil {
		return nil, false
	}
	n, err := p.dec.Decode(pkt, pkt)
	if err != nil || n == 0 {
		return nil, false
	}
	b := pkt[:n]
	if b[0] == 0 {
		return b[1:], true
	}
	count, i := int(b[0]>>4), int(b[0]&15)
	if count < 2 || i >= count || len(b) < 3 {
		return nil, false
	}
	id := binary.BigEndian.Uint16(b[1:])
	m := p.pending[id]
	if m == nil || m.count != count {
		// The sender numbers messages in turn, so by now the one
		// maxPending before this is lost.
		p.drop(id - maxPending)
		if len(p.pending) >= maxPending {
			for id := range p.pending {
				p.drop(id)
			}
		}
		p.drop(id)
		m = p.partial(count)
		p.pending[id] = m
	}
	if m.have&(1<<i) != 0 {
		return nil, false
	}
	m.parts[i] = append(m.parts[i][:0], b[3:]...)
	if m.have |= 1 << i; m.have != 1<<count-1 {
		return nil, false
	}
	p.msg = p.msg[:0]
	for _, part := range m.parts[:count] {
		p.msg = append(p.msg, part...)
	}
	p.drop(id)
	return p.msg, true
}

func (p *Packets) partial(count int) *partial {
	var m *partial
	if n := len(p.spare); n > 0 {
		m, p.spare = p.spare[n-1], p.spare[:n-1]
	} else {
		m = new(partial)
	}
	m.have, m.count = 0, count
	return m
}

// drop forgets the partial message id, if any, keeping its buffers.
func (p *Packets) drop(id uint16) {
	if m := p.pending[id]; m != nil {
		delete(p.pending, id)
		if len(p.spare) < maxSpare {
			p.spare = append(p.spare, m)
		}
	}
}

// Secret returns a key bound to the whole handshake, with which the
// protocol the session carries authenticates its ends. A client learns it
// with the server hello; until then it is nil.
func (p *Packets) Secret() []byte { return p.secret }

// udpPad is the hello padding bound that keeps hellos within MaxPacket:
// ASCII takes 4 symbols per byte, and a hello has up to 70 bytes besides.
func udpPad(rate float64) int {
	return min(255, int(MaxPacket/(4*(1+min(max(rate, 0), 1))))-70)
}

// PacketHello starts a native UDP session. The caller sends hello, and
// again until the server answers, and may encode with p at once; finish
// verifies a datagram as the server hello, after which p also decodes.
// finish runs on the goroutine that calls p.Decode.
func (c *Client) PacketHello() (hello []byte, p *Packets, finish func(pkt []byte) error, err error) {
	hello, c2s, fin, err := c.hello(udpPad(c.rate))
	if err != nil {
		return nil, nil, nil, err
	}
	p = newPackets(sudoku.Keys{Up: c2s}, sudoku.Up, c.Layout, c.rate)
	finish = func(pkt []byte) error {
		t, _, err := fin(bytes.NewReader(pkt))
		if err == nil {
			p.secret = t.key("export")
			p.dec = sudoku.NewDatagrams(sudoku.Keys{Up: c2s, Down: t.key("s2c")}, sudoku.Down, c.Layout)
		}
		return err
	}
	return hello, p, finish, nil
}

// AcceptPacket verifies a client hello datagram and returns the server
// hello to send back, the session and the user's UID.
func (s *Server) AcceptPacket(hello []byte) (reply []byte, p *Packets, uid UID, err error) {
	a, err := s.accept(bytes.NewReader(hello), udpPad(s.rate))
	if err != nil {
		return nil, nil, UID{}, err
	}
	p = newPackets(sudoku.Keys{Up: a.c2s, Down: a.s2c}, sudoku.Down, a.layout, s.rate)
	p.secret = a.export
	return a.reply, p, a.uid, nil
}
