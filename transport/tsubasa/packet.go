package tsubasa

import (
	"container/list"
	"net"
	"os"
	"time"
)

const (
	unreadDatagrams = 128 << 10
	packetCost      = 64 // bound queue metadata, including empty datagrams
)

type incomingDatagram struct {
	data  []byte
	order *list.Element
}

// PacketConn maps each destination to its own UDP stream, sharing the
// authenticated connection and receive queue across destinations.
type PacketConn struct {
	*mux
	flows                       map[string]*Conn
	queue                       list.List
	readable                    signal
	readDeadline, writeDeadline time.Time
	closed, reading             bool
}

var _ net.PacketConn = (*PacketConn)(nil)

func (pc *PacketConn) LocalAddr() net.Addr {
	return pc.local
}

// Keep each destination's receive budget independent. The list on a
// PacketConn merges their arrivals without making one slow flow evict
// packets from another. Also bound the number of empty messages.
func (c *Conn) enqueueDatagram(b []byte) {
	limit := unreadDatagrams
	if c.readingPackets || c.pc != nil && c.pc.reading {
		limit = maxDatagramMemory
	}
	cost := len(b) + packetCost
	for len(c.packets) > 0 && (c.packetBytes+len(b) > limit || len(c.packets) >= maxDatagramMemory/packetCost) {
		c.popDatagram()
	}
	p := incomingDatagram{data: b}
	if c.pc != nil {
		p.order = c.pc.queue.PushBack(c)
		c.pc.readable.wake()
	} else {
		c.readable.wake()
	}
	c.packets = append(c.packets, p)
	c.packetBytes += len(b)
	c.queuedBytes += cost
}

func (c *Conn) popDatagram() []byte {
	p := c.packets[0]
	if p.order != nil {
		c.pc.queue.Remove(p.order)
	}
	c.packets[0] = incomingDatagram{}
	c.packets = c.packets[1:]
	c.packetBytes -= len(p.data)
	c.queuedBytes -= len(p.data) + packetCost
	return p.data
}

func (pc *PacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	data, _, from, err := pc.WaitReadFrom()
	return copy(b, data), from, err
}

// WaitReadFrom hands the datagram to mihomo without truncating it to the
// default UDP buffer size. The caller owns data and need not release it.
func (pc *PacketConn) WaitReadFrom() (data []byte, put func(), from net.Addr, err error) {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	pc.reading = true
	for {
		if pc.closed {
			return nil, nil, nil, net.ErrClosed
		}
		if !pc.readDeadline.IsZero() && !time.Now().Before(pc.readDeadline) {
			return nil, nil, nil, os.ErrDeadlineExceeded
		}
		if p := pc.queue.Front(); p != nil {
			c := p.Value.(*Conn)
			return c.popDatagram(), nil, c.destination, nil
		}
		if pc.err != nil {
			return nil, nil, nil, pc.err
		}
		ch, d := pc.readable.wait(), pc.readDeadline
		pc.mu.Unlock()
		err := waitFor(ch, d)
		pc.mu.Lock()
		if err != nil && d.Equal(pc.readDeadline) {
			return nil, nil, nil, err
		}
	}
}

func (pc *PacketConn) WriteTo(b []byte, to net.Addr) (int, error) {
	if to == nil {
		return 0, &net.AddrError{Err: "missing address"}
	}
	key := to.String()
	pc.mu.Lock()
	defer pc.mu.Unlock()
	if pc.closed {
		return 0, net.ErrClosed
	}
	if pc.err != nil {
		return 0, pc.err
	}
	if !pc.writeDeadline.IsZero() && !time.Now().Before(pc.writeDeadline) {
		return 0, os.ErrDeadlineExceeded
	}
	c := pc.flows[key]
	if c == nil {
		target := "udp:" + key
		if err := checkTarget(target); err != nil {
			return 0, err
		}
		var err error
		c, err = pc.open(target)
		if err != nil {
			return 0, err
		}
		if addr, ok := to.(*net.UDPAddr); ok {
			to = net.UDPAddrFromAddrPort(addr.AddrPort())
		}
		c.pc, c.destination, c.writeDeadline = pc, to, pc.writeDeadline
		pc.flows[key] = c
	}
	return c.write(b)
}

func (pc *PacketConn) Close() error {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	if !pc.closed {
		pc.closed = true
		for pc.queue.Len() > 0 {
			pc.queue.Front().Value.(*Conn).popDatagram()
		}
		for _, c := range pc.flows {
			c.closeWrite()
			c.finish(net.ErrClosed)
		}
		delete(pc.packetConns, pc)
		pc.readable.wake()
	}
	return nil
}

func (pc *PacketConn) SetDeadline(t time.Time) error {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	pc.readDeadline = t
	pc.readable.wake()
	pc.setWriteDeadline(t)
	return nil
}

func (pc *PacketConn) SetReadDeadline(t time.Time) error {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	pc.readDeadline = t
	pc.readable.wake()
	return nil
}

func (pc *PacketConn) setWriteDeadline(t time.Time) {
	pc.writeDeadline = t
	for _, c := range pc.flows {
		c.writeDeadline = t
	}
	pc.writable.wake()
}

func (pc *PacketConn) SetWriteDeadline(t time.Time) error {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	pc.setWriteDeadline(t)
	return nil
}
