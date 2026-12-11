package nakis

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"strconv"
	"time"

	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/transport/nakis/mux"
)

func (s *Server) serveNudp(ctx context.Context, mc *Tunnel, h Handler) bool {
	if err := sendWithPad(mc, CozyByte); err != nil {
		return false
	}
	sess := mux.Server(mc, s.muxCfg)
	defer sess.Close()
	for {
		st, err := sess.Accept()
		if err != nil {
			return false
		}
		go s.serveMuxStream(ctx, st, mc.RemoteAddr(), h)
	}
}

func (s *Server) serveMuxStream(ctx context.Context, st *mux.Stream, remote net.Addr, h Handler) {
	defer func() {
		if r := recover(); r != nil {
			log.Errorln("[Nakis] mux stream panic: %v", r)
			_ = st.Close()
		}
	}()
	a, err := parseStreamAddr(st.Addr())
	if err != nil {
		_ = st.Close()
		return
	}
	switch st.Kind() {
	case mux.KindStream:
		target := net.JoinHostPort(a.host, strconv.Itoa(int(a.port)))
		h.HandleTCP(ctx, target, st)
	case mux.KindDatagram:
		if !s.cfg.UDP {
			_ = st.Close()
			return
		}
		h.HandleUDP(ctx, remote, &muxStreamPacket{st: st, host: a.host})
	default:
		_ = st.Close()
	}
}

func parseStreamAddr(b []byte) (udpAddr, error) {
	if len(b) < 2 {
		return udpAddr{}, errMangled
	}
	r := bytes.NewReader(b[1:])
	a, err := readUDAddr(r, b[0])
	if err != nil {
		return a, err
	}
	if r.Len() != 0 {
		return a, errMangled
	}
	return a, nil
}

type muxStreamPacket struct {
	st   *mux.Stream
	host string
}

func (p *muxStreamPacket) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		d, err := p.st.ReadDatagram()
		if err != nil {
			return 0, nil, err
		}
		if len(d) < 2 {
			continue
		}
		port := binary.BigEndian.Uint16(d[:2])
		n := copy(b, d[2:])
		if ip := net.ParseIP(p.host); ip != nil {
			return n, &net.UDPAddr{IP: ip, Port: int(port)}, nil
		}
		return n, muxAddr{host: p.host, port: int(port)}, nil
	}
}

func (p *muxStreamPacket) WriteTo(b []byte, addr net.Addr) (int, error) {
	a, err := udpAddrOf(addr)
	if err != nil {
		return 0, err
	}
	if a.port == 0 {
		return 0, errMangled
	}
	out := GetBuf(2 + len(b))
	binary.BigEndian.PutUint16(out, a.port)
	copy(out[2:], b)
	err = p.st.WriteDatagram(out)
	PutBuf(out)
	if err != nil {
		return 0, err
	}
	return len(b), nil
}

func (p *muxStreamPacket) Close() error { return p.st.Close() }
func (p *muxStreamPacket) LocalAddr() net.Addr {
	return muxAddr{host: "nakis", port: 0}
}

func (p *muxStreamPacket) SetDeadline(t time.Time) error {
	if err := p.st.SetReadDeadline(t); err != nil {
		return err
	}
	return p.st.SetWriteDeadline(t)
}

func (p *muxStreamPacket) SetReadDeadline(t time.Time) error  { return p.st.SetReadDeadline(t) }
func (p *muxStreamPacket) SetWriteDeadline(t time.Time) error { return p.st.SetWriteDeadline(t) }

var _ net.PacketConn = (*muxStreamPacket)(nil)
