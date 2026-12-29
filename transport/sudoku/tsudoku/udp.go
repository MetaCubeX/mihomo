package tsudoku

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/metacubex/mihomo/transport/sudoku/tsudoku/session"
)

// Native UDP carries QUIC. Each client socket is one native UDP session:
// an ASCII hello, then datagram-codec datagrams, each carrying one QUIC
// packet. udpServer and udpLink present these sessions to quic-go as the
// net.PacketConn it runs on, so that nothing QUIC-shaped reaches the wire,
// and nothing reaches QUIC that did not come from an authenticated session.

// socket is what quic-go may use of a socket besides reads and writes.
// Given SyscallConn, quic-go would read and write the file descriptor
// itself, past ReadFrom and WriteTo; without it, it leaves the socket
// buffers alone, so sized sets them.
type socket interface {
	Close() error
	LocalAddr() net.Addr
	SetDeadline(time.Time) error
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
}

// udpBuffer is the socket buffer size quic-go asks for.
const udpBuffer = 8 << 20

// sized raises the buffers of pc towards udpBuffer, as far as the system
// allows.
func sized(pc net.PacketConn) net.PacketConn {
	if c, ok := pc.(interface {
		SetReadBuffer(int) error
		SetWriteBuffer(int) error
	}); ok {
		c.SetReadBuffer(udpBuffer)
		c.SetWriteBuffer(udpBuffer)
	}
	return pc
}

func addrPort(a net.Addr) netip.AddrPort {
	if ua, ok := a.(*net.UDPAddr); ok {
		ap := ua.AddrPort()
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	ap, _ := netip.ParseAddrPort(a.String())
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

// udpServer is the server's sessions on one socket, one per client address.
// ReadFrom answers hellos and returns the QUIC packets of the sessions;
// WriteTo encodes a packet for the session of its address.
type udpServer struct {
	socket
	pc    net.PacketConn
	s     *Server
	mu    sync.RWMutex
	peers map[netip.AddrPort]*udpPeer
	swept time.Time
}

type udpPeer struct {
	addr         *net.UDPAddr // as QUIC knows the peer
	to           net.Addr     // as the socket does
	p            *session.Packets
	user         string
	hello, reply []byte
	seen         time.Time // of the last packet; owned by ReadFrom
}

func newUDPServer(pc net.PacketConn, s *Server) *udpServer {
	return &udpServer{socket: pc, pc: sized(pc), s: s, peers: make(map[netip.AddrPort]*udpPeer), swept: time.Now()}
}

func (s *udpServer) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, from, err := s.pc.ReadFrom(b)
		if err != nil {
			return 0, nil, err
		}
		pkt, ap := b[:n], addrPort(from)
		s.mu.RLock()
		u := s.peers[ap]
		s.mu.RUnlock()
		switch {
		case u == nil:
			s.accept(pkt, from, ap)
		case bytes.Equal(pkt, u.hello): // the server hello was lost
			s.pc.WriteTo(u.reply, from)
		default:
			if msg, ok := u.p.Decode(pkt); ok && len(msg) > 0 {
				u.seen = time.Now()
				return copy(b, msg), u.addr, nil
			}
		}
	}
}

// accept answers a datagram from an unknown address if it is a valid hello,
// and forgets the addresses that have been silent for long.
func (s *udpServer) accept(hello []byte, from net.Addr, ap netip.AddrPort) {
	reply, p, uid, err := s.s.hs.AcceptPacket(hello)
	if err != nil {
		return // no reply, as from a closed port
	}
	now := time.Now()
	u := &udpPeer{addr: net.UDPAddrFromAddrPort(ap), to: from, p: p, user: s.s.users[uid],
		hello: bytes.Clone(hello), reply: reply, seen: now}
	s.mu.Lock()
	if now.Sub(s.swept) > peerIdle {
		for a, v := range s.peers {
			if now.Sub(v.seen) > peerIdle {
				delete(s.peers, a)
			}
		}
		s.swept = now
	}
	s.peers[ap] = u
	s.mu.Unlock()
	s.pc.WriteTo(reply, from)
}

func (s *udpServer) peer(a net.Addr) *udpPeer {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.peers[addrPort(a)]
}

// WriteTo never fails: a packet that cannot be sent is lost, as on UDP,
// and QUIC recovers.
func (s *udpServer) WriteTo(b []byte, to net.Addr) (int, error) {
	if u := s.peer(to); u != nil {
		u.p.Encode(b, func(pkt []byte) error {
			_, err := s.pc.WriteTo(pkt, u.to)
			return err
		})
	}
	return len(b), nil
}

// udpLink is a client session on a socket of its own.
type udpLink struct {
	socket
	pc     net.PacketConn
	server net.Addr
	hello  []byte
	p      *session.Packets
	finish func([]byte) error
	ready  atomic.Bool // the server hello arrived
}

func newLink(hs *session.Client, pc net.PacketConn, server net.Addr) (*udpLink, error) {
	hello, p, finish, err := hs.PacketHello()
	if err != nil {
		return nil, err
	}
	return &udpLink{socket: pc, pc: sized(pc), server: server, hello: hello, p: p, finish: finish}, nil
}

func (l *udpLink) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, _, err := l.pc.ReadFrom(b)
		if errors.Is(err, syscall.ECONNREFUSED) {
			continue // the server is not up (yet)
		}
		if err != nil {
			return 0, nil, err
		}
		pkt := b[:n]
		if !l.ready.Load() {
			l.ready.Store(l.finish(pkt) == nil)
			continue
		}
		if msg, ok := l.p.Decode(pkt); ok && len(msg) > 0 {
			return copy(b, msg), l.server, nil
		}
	}
}

// WriteTo sends b to the server, preceded by the hello until the server
// hello arrives: QUIC's retransmissions also retransmit the hello. Like
// udpServer.WriteTo, it never fails.
func (l *udpLink) WriteTo(b []byte, _ net.Addr) (int, error) {
	if !l.ready.Load() {
		l.pc.WriteTo(l.hello, l.server)
	}
	l.p.Encode(b, l.write)
	return len(b), nil
}

func (l *udpLink) write(b []byte) error {
	_, err := l.pc.WriteTo(b, l.server)
	return err
}
