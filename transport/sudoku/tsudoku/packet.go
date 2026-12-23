package tsudoku

import (
	"errors"
	"net"
	"time"

	"github.com/metacubex/mihomo/common/pool"
	"github.com/metacubex/mihomo/transport/socks5"
	"github.com/metacubex/mihomo/transport/sudoku/tsudoku/mux"
)

var errDeadline = errors.New("sudoku: deadline not supported")

// PacketConn presents an association as a net.PacketConn whose addresses
// are the targets of the datagrams.
type PacketConn struct {
	Datagrams
}

func NewPacketConn(d Datagrams) *PacketConn { return &PacketConn{Datagrams: d} }

func (c *PacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		msg, err := c.ReadDatagram()
		if err != nil {
			return 0, nil, err
		}
		a := socks5.SplitAddr(msg)
		if a == nil {
			continue
		}
		ua := a.UDPAddr()
		if ua == nil { // a name: the server answers from addresses
			continue
		}
		return copy(b, msg[len(a):]), ua, nil
	}
}

// WriteTo drops what is too large to carry, as UDP may.
func (c *PacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	a := socks5.ParseAddrToSocksAddr(addr)
	if a == nil {
		return 0, socks5.ErrAddressNotSupported
	}
	if len(a)+len(b) > mux.MaxDatagram {
		return len(b), nil
	}
	msg := pool.Get(len(a) + len(b)) // the carriers copy what they send
	defer pool.Put(msg)
	copy(msg[copy(msg, a):], b)
	return len(b), c.WriteDatagram(msg)
}

func (c *PacketConn) LocalAddr() net.Addr {
	if l, ok := c.Datagrams.(interface{ LocalAddr() net.Addr }); ok {
		return l.LocalAddr()
	}
	return &net.UDPAddr{}
}

func (c *PacketConn) SetDeadline(t time.Time) error { return c.SetReadDeadline(t) }

func (c *PacketConn) SetReadDeadline(t time.Time) error {
	if d, ok := c.Datagrams.(interface{ SetReadDeadline(time.Time) error }); ok {
		return d.SetReadDeadline(t)
	}
	return errDeadline
}

func (c *PacketConn) SetWriteDeadline(time.Time) error { return nil }
