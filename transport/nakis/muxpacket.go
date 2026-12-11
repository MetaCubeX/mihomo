package nakis

import (
	"encoding/binary"
	"errors"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/transport/nakis/mux"
)

const muxFlowCap = 512

type muxAddr struct {
	host string
	port int
}

func (a muxAddr) Network() string { return "udp" }
func (a muxAddr) String() string  { return net.JoinHostPort(a.host, strconv.Itoa(a.port)) }

type muxPacket struct {
	from muxAddr
	data []byte
}

type muxFlow struct {
	host string
	st   *mux.Stream
}

type muxPacketConn struct {
	c    *Client
	link *muxLink

	recv chan muxPacket
	done chan struct{}
	once sync.Once
	rd   muxDeadline
	wd   muxDeadline

	mu    sync.Mutex
	flows map[string]*muxFlow
}

func newMuxPacketConn(c *Client, link *muxLink) *muxPacketConn {
	return &muxPacketConn{
		c:     c,
		link:  link,
		recv:  make(chan muxPacket, 256),
		done:  make(chan struct{}),
		flows: make(map[string]*muxFlow),
	}
}

func (p *muxPacketConn) deliver(a muxAddr, data []byte) {
	cp := GetBuf(len(data))
	copy(cp, data)
	select {
	case p.recv <- muxPacket{from: a, data: cp}:
	default:
		PutBuf(cp)
	}
}

func (p *muxPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case <-p.done:
		return 0, nil, net.ErrClosed
	case <-p.rd.wait():
		return 0, nil, os.ErrDeadlineExceeded
	default:
	}
	select {
	case item := <-p.recv:
		n := copy(b, item.data)
		PutBuf(item.data)
		if ip := net.ParseIP(item.from.host); ip != nil {
			return n, &net.UDPAddr{IP: ip, Port: item.from.port}, nil
		}
		return n, item.from, nil
	case <-p.done:
		return 0, nil, net.ErrClosed
	case <-p.rd.wait():
		return 0, nil, os.ErrDeadlineExceeded
	}
}

func (p *muxPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	select {
	case <-p.done:
		return 0, net.ErrClosed
	case <-p.wd.wait():
		return 0, os.ErrDeadlineExceeded
	default:
	}
	a, err := udpAddrOf(addr)
	if err != nil {
		return 0, err
	}
	if a.port == 0 {
		return 0, errors.New("nakis: missing destination port")
	}
	f, err := p.flow(a.host)
	if err != nil {
		return 0, err
	}
	out := GetBuf(2 + len(b))
	binary.BigEndian.PutUint16(out, a.port)
	copy(out[2:], b)
	err = f.st.WriteDatagram(out)
	PutBuf(out)
	if err != nil {
		p.drop(f)
		return 0, err
	}
	return len(b), nil
}

func (p *muxPacketConn) flow(host string) (*muxFlow, error) {
	key := strings.ToLower(host)
	p.mu.Lock()
	defer p.mu.Unlock()
	if f := p.flows[key]; f != nil {
		return f, nil
	}
	if len(p.flows) >= muxFlowCap {
		for k, f := range p.flows {
			delete(p.flows, k)
			_ = f.st.Close()
			break
		}
	}
	st, err := p.link.open(p.c.ctx, mux.KindDatagram, host, 0)
	if err != nil {
		return nil, err
	}
	f := &muxFlow{host: host, st: st}
	p.flows[key] = f
	go p.read(f)
	return f, nil
}

func (p *muxPacketConn) read(f *muxFlow) {
	for {
		d, err := f.st.ReadDatagram()
		if err != nil {
			p.drop(f)
			return
		}
		if len(d) < 2 {
			continue
		}
		port := binary.BigEndian.Uint16(d[:2])
		p.deliver(muxAddr{host: f.host, port: int(port)}, d[2:])
	}
}

func (p *muxPacketConn) drop(f *muxFlow) {
	p.mu.Lock()
	if p.flows[strings.ToLower(f.host)] == f {
		delete(p.flows, strings.ToLower(f.host))
	}
	p.mu.Unlock()
	_ = f.st.Close()
}

func (p *muxPacketConn) Close() error {
	p.once.Do(func() {
		close(p.done)
		p.mu.Lock()
		flows := make([]*muxFlow, 0, len(p.flows))
		for _, f := range p.flows {
			flows = append(flows, f)
		}
		p.flows = map[string]*muxFlow{}
		p.mu.Unlock()
		for _, f := range flows {
			_ = f.st.Close()
		}
	})
	return nil
}

func (p *muxPacketConn) LocalAddr() net.Addr { return muxAddr{host: "nakis", port: 0} }

func (p *muxPacketConn) SetDeadline(t time.Time) error {
	p.rd.set(t)
	p.wd.set(t)
	return nil
}

func (p *muxPacketConn) SetReadDeadline(t time.Time) error {
	p.rd.set(t)
	return nil
}

func (p *muxPacketConn) SetWriteDeadline(t time.Time) error {
	p.wd.set(t)
	return nil
}

var _ net.PacketConn = (*muxPacketConn)(nil)
