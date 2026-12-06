package outbound

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"

	"github.com/metacubex/quic-go/quicvarint"
)

// Bound UDP proxying (draft-ietf-masque-connect-udp-listen).

const (
	capsuleTypeDatagram          = 0x00
	capsuleTypeCompressionAssign = 0x11
	capsuleTypeCompressionAck    = 0x12
	capsuleTypeCompressionClose  = 0x13

	bindIPVersionUncompressed = 0
	bindIPVersion4            = 4
	bindIPVersion6            = 6

	maxDatagramCapsule = 65535 + 64
	maxControlCapsule  = 1024
)

type bindContext struct {
	id     uint64
	target netip.AddrPort
	acked  bool
	closed bool
}

type httpPacketConn struct {
	net.Conn
	reader *bufio.Reader

	access       sync.Mutex
	nextID       uint64
	uncompressed uint64
	assigned     bool
	targets      map[netip.AddrPort]*bindContext
	contexts     map[uint64]*bindContext
}

func newHttpPacketConn(conn net.Conn, reader *bufio.Reader) *httpPacketConn {
	c := &httpPacketConn{
		Conn:     conn,
		reader:   reader,
		nextID:   2,
		targets:  make(map[netip.AddrPort]*bindContext),
		contexts: make(map[uint64]*bindContext),
	}
	// The uncompressed context carries datagrams to an address until its own
	// context is acknowledged, and datagrams from senders without a context.
	c.uncompressed = c.allocateID()
	c.contexts[c.uncompressed] = &bindContext{id: c.uncompressed}
	return c
}

func (c *httpPacketConn) allocateID() uint64 {
	id := c.nextID
	c.nextID += 2
	return id
}

func (c *httpPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	udpAddr, ok := addr.(*net.UDPAddr)
	if !ok {
		return 0, errors.New("invalid udp address")
	}
	dest := udpAddr.AddrPort()
	dest = netip.AddrPortFrom(dest.Addr().Unmap(), dest.Port())
	c.access.Lock()
	defer c.access.Unlock()
	var capsules []byte
	if !c.assigned {
		capsules = appendCapsuleHeader(capsules, capsuleTypeCompressionAssign, quicvarint.Len(c.uncompressed)+1)
		capsules = quicvarint.Append(capsules, c.uncompressed)
		capsules = append(capsules, bindIPVersionUncompressed)
		c.assigned = true
	}
	target := c.targets[dest]
	if target == nil {
		target = &bindContext{id: c.allocateID(), target: dest}
		c.targets[dest] = target
		c.contexts[target.id] = target
		capsules = appendAssignCapsule(capsules, target.id, dest)
	}
	if target.closed {
		return len(b), nil
	}
	if !target.acked && c.uncompressed != 0 {
		capsules = appendDatagramCapsule(capsules, c.uncompressed, &dest, b)
	} else {
		capsules = appendDatagramCapsule(capsules, target.id, nil, b)
	}
	if _, err := c.Conn.Write(capsules); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *httpPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		capsuleType, err := quicvarint.Read(c.reader)
		if err != nil {
			return 0, nil, err
		}
		length, err := quicvarint.Read(c.reader)
		if err != nil {
			return 0, nil, err
		}
		switch capsuleType {
		case capsuleTypeDatagram:
			if length > maxDatagramCapsule {
				return 0, nil, errors.New("datagram capsule too large")
			}
			body := make([]byte, length)
			if _, err = io.ReadFull(c.reader, body); err != nil {
				return 0, nil, err
			}
			if payload, source := c.parseDatagram(body); source.IsValid() {
				return copy(b, payload), net.UDPAddrFromAddrPort(source), nil
			}
		case capsuleTypeCompressionAssign, capsuleTypeCompressionAck, capsuleTypeCompressionClose:
			if length > maxControlCapsule {
				return 0, nil, errors.New("capsule too large")
			}
			body := make([]byte, length)
			if _, err = io.ReadFull(c.reader, body); err != nil {
				return 0, nil, err
			}
			if err = c.handleControl(capsuleType, body); err != nil {
				return 0, nil, err
			}
		default:
			if _, err = c.reader.Discard(int(length)); err != nil {
				return 0, nil, err
			}
		}
	}
}

func (c *httpPacketConn) parseDatagram(body []byte) ([]byte, netip.AddrPort) {
	contextID, n, err := quicvarint.Parse(body)
	if err != nil {
		return nil, netip.AddrPort{}
	}
	body = body[n:]
	c.access.Lock()
	defer c.access.Unlock()
	if contextID == c.uncompressed {
		source, n := decodeBindAddress(body)
		return body[n:], source
	}
	if target := c.contexts[contextID]; target != nil {
		return body, target.target
	}
	return nil, netip.AddrPort{}
}

func (c *httpPacketConn) handleControl(capsuleType uint64, body []byte) error {
	contextID, n, err := quicvarint.Parse(body)
	if err != nil {
		return errors.New("malformed capsule")
	}
	body = body[n:]
	c.access.Lock()
	defer c.access.Unlock()
	target := c.contexts[contextID]
	switch capsuleType {
	case capsuleTypeCompressionAssign:
		if contextID%2 == 0 {
			return errors.New("proxy assigned a client context ID")
		}
		address, n := decodeBindAddress(body)
		if n == 0 || n != len(body) || target != nil {
			_, err = c.Conn.Write(appendIDCapsule(nil, capsuleTypeCompressionClose, contextID))
			return err
		}
		assigned := &bindContext{id: contextID, target: address, acked: true}
		c.contexts[contextID] = assigned
		if existing := c.targets[address]; existing == nil || existing.closed {
			c.targets[address] = assigned
		}
		_, err = c.Conn.Write(appendIDCapsule(nil, capsuleTypeCompressionAck, contextID))
		return err
	case capsuleTypeCompressionAck:
		if target != nil {
			target.acked = true
		}
	case capsuleTypeCompressionClose:
		if target != nil {
			delete(c.contexts, contextID)
			target.closed = true
			if contextID == c.uncompressed {
				c.uncompressed = 0
			}
		}
	}
	return nil
}

func appendCapsuleHeader(b []byte, capsuleType uint64, length int) []byte {
	return quicvarint.Append(quicvarint.Append(b, capsuleType), uint64(length))
}

func bindAddressLength(address netip.AddrPort) int {
	return 1 + address.Addr().BitLen()/8 + 2
}

func appendBindAddress(b []byte, address netip.AddrPort) []byte {
	if address.Addr().Is4() {
		b = append(b, bindIPVersion4)
	} else {
		b = append(b, bindIPVersion6)
	}
	b = append(b, address.Addr().AsSlice()...)
	return binary.BigEndian.AppendUint16(b, address.Port())
}

func decodeBindAddress(b []byte) (netip.AddrPort, int) {
	if len(b) == 0 {
		return netip.AddrPort{}, 0
	}
	var addressLength int
	switch b[0] {
	case bindIPVersion4:
		addressLength = 4
	case bindIPVersion6:
		addressLength = 16
	default:
		return netip.AddrPort{}, 0
	}
	if len(b) < 1+addressLength+2 {
		return netip.AddrPort{}, 0
	}
	addr, _ := netip.AddrFromSlice(b[1 : 1+addressLength])
	port := binary.BigEndian.Uint16(b[1+addressLength:])
	return netip.AddrPortFrom(addr.Unmap(), port), 1 + addressLength + 2
}

func appendAssignCapsule(b []byte, contextID uint64, target netip.AddrPort) []byte {
	b = appendCapsuleHeader(b, capsuleTypeCompressionAssign, quicvarint.Len(contextID)+bindAddressLength(target))
	b = quicvarint.Append(b, contextID)
	return appendBindAddress(b, target)
}

func appendIDCapsule(b []byte, capsuleType uint64, contextID uint64) []byte {
	b = appendCapsuleHeader(b, capsuleType, quicvarint.Len(contextID))
	return quicvarint.Append(b, contextID)
}

func appendDatagramCapsule(b []byte, contextID uint64, address *netip.AddrPort, payload []byte) []byte {
	length := quicvarint.Len(contextID) + len(payload)
	if address != nil {
		length += bindAddressLength(*address)
	}
	b = appendCapsuleHeader(b, capsuleTypeDatagram, length)
	b = quicvarint.Append(b, contextID)
	if address != nil {
		b = appendBindAddress(b, *address)
	}
	return append(b, payload...)
}
