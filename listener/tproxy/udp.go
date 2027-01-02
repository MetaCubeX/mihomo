package tproxy

import (
	"net"
	"net/netip"

	"github.com/metacubex/mihomo/adapter/inbound"
	"github.com/metacubex/mihomo/common/pool"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/socks5"

	"golang.org/x/exp/slices"
)

type UDPListener struct {
	packetConn net.PacketConn
	addr       string
	closed     bool
}

// RawAddress implements C.Listener
func (l *UDPListener) RawAddress() string {
	return l.addr
}

// Address implements C.Listener
func (l *UDPListener) Address() string {
	return l.packetConn.LocalAddr().String()
}

// Close implements C.Listener
func (l *UDPListener) Close() error {
	l.closed = true
	return l.packetConn.Close()
}

// UDPOptions applies only to transparent UDP reply sockets.
type UDPOptions struct {
	// ReplyHopLimit sets the IPv4 TTL or IPv6 unicast hop limit on Linux.
	// The zero value leaves the operating system default unchanged.
	ReplyHopLimit uint8
}

func NewUDP(addr string, tunnel C.Tunnel, additions ...inbound.Addition) (*UDPListener, error) {
	return UDPOptions{}.Listen(addr, tunnel, additions...)
}

func (o UDPOptions) Listen(addr string, tunnel C.Tunnel, additions ...inbound.Addition) (*UDPListener, error) {
	if len(additions) == 0 {
		additions = []inbound.Addition{
			inbound.WithInName("DEFAULT-TPROXY"),
			inbound.WithSpecialRules(""),
		}
	}
	l, err := net.ListenPacket("udp", addr)
	if err != nil {
		return nil, err
	}

	rl := &UDPListener{
		packetConn: l,
		addr:       addr,
	}

	c := l.(*net.UDPConn)

	rc, err := c.SyscallConn()
	if err != nil {
		return nil, err
	}

	err = setsockopt(rc, addr)
	if err != nil {
		return nil, err
	}

	go func() {
		oob := make([]byte, 1024)
		for {
			buf := pool.Get(pool.UDPBufferSize)
			n, oobn, _, lAddr, err := c.ReadMsgUDPAddrPort(buf, oob)
			if err != nil {
				pool.Put(buf)
				if rl.closed {
					break
				}
				continue
			}

			rAddr, err := getOrigDst(oob[:oobn])
			if err != nil {
				pool.Put(buf)
				continue
			}

			dscp, _ := getDSCP(oob[:oobn])
			additions := append(slices.Clip(additions), inbound.WithDSCP(dscp)) // don't change outside additions

			if rAddr.Addr().Is4() {
				// try to unmap 4in6 address
				lAddr = netip.AddrPortFrom(lAddr.Addr().Unmap(), lAddr.Port())
			}
			o.handlePacketConn(l, tunnel, buf[:n], lAddr, rAddr, additions...)
		}
	}()

	return rl, nil
}

func (o UDPOptions) handlePacketConn(pc net.PacketConn, tunnel C.Tunnel, buf []byte, lAddr, rAddr netip.AddrPort, additions ...inbound.Addition) {
	target := socks5.AddrFromStdAddrPort(rAddr)
	pkt := &packet{
		options:   o,
		pc:        pc,
		lAddr:     lAddr,
		buf:       buf,
		tunnel:    tunnel,
		additions: additions,
	}
	packet, metadata := inbound.NewPacket(target, pkt, C.TPROXY, additions...)
	if o.ReplyHopLimit != 0 {
		metadata.UDPReplyHopLimit = o.ReplyHopLimit
		pkt.sourceKey = metadata.UDPSourceKey()
	}
	tunnel.HandleUDPPacket(packet, metadata)
}
