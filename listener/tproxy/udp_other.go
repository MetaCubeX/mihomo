//go:build !linux

package tproxy

import (
	"errors"
	"net"
	"net/netip"
)

func getOrigDst(oob []byte) (netip.AddrPort, error) {
	return netip.AddrPort{}, errors.New("UDP redir not supported on current platform")
}

func getDSCP(oob []byte) (uint8, error) {
	return 0, errors.New("UDP redir not supported on current platform")
}

func listenReply(lAddr, rAddr netip.AddrPort) (*net.UDPConn, error) {
	return nil, errors.New("UDP redir not supported on current platform")
}

func writeReply(uc *net.UDPConn, b []byte, lAddr, rAddr netip.AddrPort) (int, error) {
	return 0, errors.New("UDP redir not supported on current platform")
}
