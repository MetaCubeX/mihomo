//go:build linux

package tproxy

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	IPV6_TRANSPARENT     = 0x4b
	IPV6_RECVORIGDSTADDR = 0x4a
)

// Binding the original destination before connect can capture unrelated
// packets, e.g. queries to a DNS resolver on the same host. Bind only the
// port on a special-purpose address and supply the source IP per datagram.
var (
	replyAddr4 = netip.MustParseAddr("192.0.0.8") // RFC 7600
	replyAddr6 = netip.MustParseAddr("100::1")    // RFC 6666
)

func listenReply(from, to netip.AddrPort) (*net.UDPConn, error) {
	network, ip := "udp6", replyAddr6
	if from.Addr().Unmap().Is4() && to.Addr().Unmap().Is4() {
		network, ip = "udp4", replyAddr4
	}
	lc := net.ListenConfig{Control: func(_, addr string, rc syscall.RawConn) error {
		return setsockopt(rc, addr)
	}}
	pc, err := lc.ListenPacket(context.Background(), network, netip.AddrPortFrom(ip, from.Port()).String())
	if err != nil {
		return nil, err
	}
	return pc.(*net.UDPConn), nil
}

// writeReply sends b to rAddr as if from lAddr.
func writeReply(uc *net.UDPConn, b []byte, lAddr, rAddr netip.AddrPort) (int, error) {
	from := lAddr.Addr().Unmap()
	var oob []byte
	if from.Is4() {
		oob = unix.PktInfo4(&unix.Inet4Pktinfo{Spec_dst: from.As4()})
	} else {
		oob = unix.PktInfo6(&unix.Inet6Pktinfo{Addr: from.As16()})
	}
	n, _, err := uc.WriteMsgUDPAddrPort(b, oob, netip.AddrPortFrom(rAddr.Addr().Unmap(), rAddr.Port()))
	return n, err
}

func getOrigDst(oob []byte) (netip.AddrPort, error) {
	// oob contains socket control messages which we need to parse.
	scms, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("parse control message: %w", err)
	}

	// retrieve the destination address from the SCM.
	var sa unix.Sockaddr
	for i := range scms {
		sa, err = unix.ParseOrigDstAddr(&scms[i])
		if err == nil {
			break
		}
	}

	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("retrieve destination: %w", err)
	}

	// encode the destination address into a cmsg.
	var rAddr netip.AddrPort
	switch v := sa.(type) {
	case *unix.SockaddrInet4:
		rAddr = netip.AddrPortFrom(netip.AddrFrom4(v.Addr), uint16(v.Port))
	case *unix.SockaddrInet6:
		rAddr = netip.AddrPortFrom(netip.AddrFrom16(v.Addr), uint16(v.Port))
	default:
		return netip.AddrPort{}, fmt.Errorf("unsupported address type: %T", v)
	}

	return rAddr, nil
}

func getDSCP(oob []byte) (uint8, error) {
	scms, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return 0, fmt.Errorf("parse control message: %w", err)
	}
	var dscp uint8
	for i := range scms {
		dscp, err = parseDSCP(&scms[i])
		if err == nil {
			break
		}
	}

	if err != nil {
		return 0, fmt.Errorf("retrieve DSCP: %w", err)
	}
	return dscp, nil
}

func parseDSCP(m *unix.SocketControlMessage) (uint8, error) {
	switch {
	case m.Header.Level == unix.SOL_IP && m.Header.Type == unix.IP_TOS:
		dscp := uint8(m.Data[0] >> 2)
		return dscp, nil

	case m.Header.Level == unix.SOL_IPV6 && m.Header.Type == unix.IPV6_TCLASS:
		dscp := uint8(m.Data[0] >> 2)
		return dscp, nil

	default:
		return 0, nil
	}
}
