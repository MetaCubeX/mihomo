//go:build !no_tsubasa

package tsubasa

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/metacubex/mihomo/common/net/deadline"
)

type datagram struct {
	data []byte
	from netip.AddrPort
}

// Mihomo 按源地址复用 PacketConn，Tsubasa 的一条流只连接一个目的地址。
type packetConn struct {
	client *Client
	done   chan struct{}
	input  chan datagram
	flows  map[netip.AddrPort]*stream

	readDeadline  deadline.PipeDeadline
	writeDeadline deadline.PipeDeadline
}

func (c *Client) ListenPacket() (net.PacketConn, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return nil, c.err
	}
	if c.keys == nil || !c.keys.datagrams {
		return nil, errors.New("tsubasa: server does not support UDP datagrams")
	}
	return &packetConn{
		client:        c,
		done:          make(chan struct{}),
		input:         make(chan datagram, 64),
		flows:         make(map[netip.AddrPort]*stream),
		readDeadline:  deadline.MakePipeDeadline(),
		writeDeadline: deadline.MakePipeDeadline(),
	}, nil
}

func (p *packetConn) checkLocked(timeout <-chan struct{}) error {
	if p.client.err != nil {
		return p.client.err
	}
	select {
	case <-p.done:
		return net.ErrClosed
	case <-timeout:
		return os.ErrDeadlineExceeded
	default:
		return nil
	}
}

func (p *packetConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	dst, ok := addr.(interface{ AddrPort() netip.AddrPort })
	if !ok {
		return 0, net.InvalidAddrError("tsubasa: expected a UDP address")
	}
	if a, ok := addr.(*net.UDPAddr); ok && (a == nil || a.Port <= 0 || a.Port > 65535) {
		return 0, net.InvalidAddrError("tsubasa: invalid UDP port")
	}
	ap := dst.AddrPort()
	if !ap.IsValid() || ap.Port() == 0 {
		return 0, net.InvalidAddrError("tsubasa: invalid UDP destination")
	}
	ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())

	c := p.client
	c.mu.Lock()
	defer c.mu.Unlock()
	for {
		timeout := p.writeDeadline.Wait()
		if err := p.checkLocked(timeout); err != nil {
			return 0, err
		}
		if len(b) > c.budget-64 {
			return 0, errors.New("tsubasa: UDP datagram exceeds packet budget")
		}
		s := p.flows[ap]
		// 每条流占用远端套接字，限制单个来源同时连接的目的地数量。
		if s == nil && len(p.flows) >= 256 {
			return 0, errors.New("tsubasa: too many UDP destinations")
		}
		if c.blocked() {
			if err := c.wait(timeout); err != nil {
				return 0, err
			}
			// 等待期间会释放会话锁，原来的流可能已经被远端回收。
			continue
		}
		created := s == nil
		if created {
			var err error
			s, err = c.openLocked("udp:" + ap.String())
			if err != nil {
				return 0, err
			}
			s.udp, s.dst = p, ap
			p.flows[ap] = s
			if c.blocked() {
				continue
			}
		}
		if err := c.send(streamFrame{kind: frameDatagram, id: s.id, data: b}); err != nil {
			if created {
				_ = s.closeLocked()
			}
			return 0, err
		}
		return len(b), nil
	}
}

func (p *packetConn) WaitReadFrom() ([]byte, func(), net.Addr, error) {
	c := p.client
	c.mu.Lock()
	timeout := p.readDeadline.Wait()
	err := p.checkLocked(timeout)
	c.mu.Unlock()
	if err != nil {
		return nil, nil, nil, err
	}
	select {
	case <-c.done:
		return nil, nil, nil, net.ErrClosed
	case <-p.done:
		return nil, nil, nil, net.ErrClosed
	case <-timeout:
		return nil, nil, nil, os.ErrDeadlineExceeded
	case d := <-p.input:
		return d.data, nil, net.UDPAddrFromAddrPort(d.from), nil
	}
}

func (p *packetConn) ReadFrom(b []byte) (int, net.Addr, error) {
	data, _, addr, err := p.WaitReadFrom()
	return copy(b, data), addr, err
}

func (p *packetConn) Close() error {
	c := p.client
	c.mu.Lock()
	defer c.mu.Unlock()
	select {
	case <-p.done:
		return nil
	default:
		close(p.done)
	}
	p.readDeadline.Set(time.Time{})
	p.writeDeadline.Set(time.Time{})
	c.notify() // 尚未建流的写入也可能正在等待发送窗口。
	for _, s := range p.flows {
		_ = s.closeLocked()
	}
	return nil
}

func (p *packetConn) LocalAddr() net.Addr {
	c := p.client
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.paths) == 0 {
		return &net.UDPAddr{}
	}
	return c.paths[0].LocalAddr()
}

func (p *packetConn) setDeadline(t time.Time, deadlines ...*deadline.PipeDeadline) error {
	p.client.mu.Lock()
	defer p.client.mu.Unlock()
	if err := p.checkLocked(nil); err != nil {
		return err
	}
	for _, d := range deadlines {
		d.Set(t)
	}
	return nil
}

func (p *packetConn) SetDeadline(t time.Time) error {
	return p.setDeadline(t, &p.readDeadline, &p.writeDeadline)
}

func (p *packetConn) SetReadDeadline(t time.Time) error {
	return p.setDeadline(t, &p.readDeadline)
}

func (p *packetConn) SetWriteDeadline(t time.Time) error {
	return p.setDeadline(t, &p.writeDeadline)
}
