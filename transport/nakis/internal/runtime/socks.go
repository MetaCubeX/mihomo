package runtime

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"

	"github.com/metacubex/mihomo/transport/nakis/internal/protocol"
)

type socksReq struct {
	cmd  byte
	host string
	port uint16
}

var (
	replyOK    = []byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	replyNoCmd = []byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0}
	replyNoAdr = []byte{5, 8, 0, 1, 0, 0, 0, 0, 0, 0}
	replyBad   = []byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0}
	errProto   = errors.New("socks5: protocol error")
)

func replyForCode(code byte) []byte {
	return []byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0}
}

func socksReplyForError(err error) []byte {
	var mew *protocol.MewError
	if errors.As(err, &mew) {
		msg := strings.ToLower(mew.Msg)
		switch {
		case strings.Contains(msg, "not allowed") || strings.Contains(msg, "private"):
			return replyForCode(2)
		case strings.Contains(msg, "refused"):
			return replyForCode(5)
		case strings.Contains(msg, "unreachable") || strings.Contains(msg, "not found") ||
			strings.Contains(msg, "lookup") || strings.Contains(msg, "timed out") || strings.Contains(msg, "timeout"):
			return replyForCode(4)
		}
	}
	if errors.Is(err, errProto) {
		return replyForCode(8)
	}
	return replyForCode(1)
}

func readSocksAddr(c io.Reader, atyp byte) (string, uint16, error) {
	switch atyp {
	case 1:
		var b [4]byte
		if _, err := io.ReadFull(c, b[:]); err != nil {
			return "", 0, err
		}
		return netip.AddrFrom4(b).String(), 0, nil
	case 4:
		var b [16]byte
		if _, err := io.ReadFull(c, b[:]); err != nil {
			return "", 0, err
		}
		return netip.AddrFrom16(b).String(), 0, nil
	case 3:
		var n [1]byte
		if _, err := io.ReadFull(c, n[:]); err != nil {
			return "", 0, err
		}
		if n[0] == 0 {
			return "", 0, errProto
		}
		name := make([]byte, n[0])
		if _, err := io.ReadFull(c, name); err != nil {
			return "", 0, err
		}
		host := string(name)
		if !protocol.GoodName(host) {
			return "", 0, errProto
		}
		return host, 0, nil
	default:
		return "", 0, errProto
	}
}

func SocksRequest(c net.Conn) (socksReq, error) {
	var r socksReq
	var h [2]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		return r, err
	}
	if h[0] != 5 {
		return r, errProto
	}
	methods := make([]byte, int(h[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return r, err
	}
	ok := false
	for _, m := range methods {
		if m == 0 {
			ok = true
		}
	}
	if !ok {
		_, _ = c.Write([]byte{5, 0xff})
		return r, errors.New("socks5: no no-auth method")
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return r, err
	}
	var req [4]byte
	if _, err := io.ReadFull(c, req[:]); err != nil {
		return r, err
	}
	if req[0] != 5 {
		return r, errProto
	}
	if req[2] != 0 {
		_, _ = c.Write(replyBad)
		return r, errProto
	}
	if req[3] != 1 && req[3] != 3 && req[3] != 4 {
		_, _ = c.Write(replyNoAdr)
		return r, fmt.Errorf("socks5: address type %d unsupported", req[3])
	}
	host, _, err := readSocksAddr(c, req[3])
	if err != nil {
		if errors.Is(err, errProto) {
			_, _ = c.Write(replyNoAdr)
		}
		return r, err
	}
	var pb [2]byte
	if _, err := io.ReadFull(c, pb[:]); err != nil {
		return r, err
	}
	port := binary.BigEndian.Uint16(pb[:])
	if req[1] != 1 && req[1] != 3 {
		_, _ = c.Write(replyNoCmd)
		return r, fmt.Errorf("socks5: command %d unsupported", req[1])
	}
	if req[1] == 1 && port == 0 {
		_, _ = c.Write(replyBad)
		return r, fmt.Errorf("socks5: tcp port 0")
	}
	return socksReq{cmd: req[1], host: host, port: port}, nil
}

func parseSocksUDP(p []byte) (string, uint16, []byte, bool) {
	if len(p) < 4 || p[0] != 0 || p[1] != 0 || p[2] != 0 {
		return "", 0, nil, false
	}
	atyp := p[3]
	if atyp != 1 && atyp != 3 && atyp != 4 {
		return "", 0, nil, false
	}
	r := bytes.NewReader(p[4:])
	host, _, err := readSocksAddr(r, atyp)
	if err != nil {
		return "", 0, nil, false
	}
	var pb [2]byte
	if _, err := io.ReadFull(r, pb[:]); err != nil {
		return "", 0, nil, false
	}
	port := binary.BigEndian.Uint16(pb[:])
	if port == 0 {
		return "", 0, nil, false
	}
	return host, port, p[len(p)-r.Len():], true
}

func socksUDPReply(host string, port uint16, data []byte) ([]byte, bool) {
	a, err := protocol.PackAddr(host, port)
	if err != nil {
		return nil, false
	}
	b := make([]byte, 0, 3+len(a)+len(data))
	b = append(b, 0, 0, 0)
	b = append(b, a...)
	b = append(b, data...)
	return b, true
}

func socksBound(ip net.IP, port int) []byte {
	var b []byte
	switch {
	case ip.To4() != nil:
		b = append([]byte{5, 0, 0, 1}, ip.To4()...)
	case ip.To16() != nil:
		b = append([]byte{5, 0, 0, 4}, ip.To16()...)
	default:
		b = []byte{5, 0, 0, 1, 0, 0, 0, 0}
	}
	return binary.BigEndian.AppendUint16(b, uint16(port))
}
