package protocol

import (
	"crypto/hmac"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"

	"github.com/metacubex/mihomo/transport/nakis/internal/paw"
)

const (
	Cozy byte = 0
	Oops byte = 2

	AuthSize = paw.Size
)

func Purr(id paw.Key, binding []byte) []byte {
	s := id.Knead("nakis/auth", binding)
	return s[:]
}

func Match(id paw.Key, binding, got []byte) bool {
	return hmac.Equal(Purr(id, binding), got)
}

func Ack(id paw.Key, binding []byte) []byte {
	s := id.Knead("nakis/ack", binding)
	return s[:]
}

type MewError struct {
	Code byte
	Msg  string
}

func (e *MewError) Error() string {
	if e.Msg == "" {
		return fmt.Sprintf("nakis peer code %d", e.Code)
	}
	return e.Msg
}

func Yelp(code byte, msg string) []byte {
	if len(msg) > 250 {
		msg = msg[:250]
	}
	b := make([]byte, 0, 3+len(msg))
	b = append(b, Oops, code, byte(len(msg)))
	return append(b, msg...)
}

func ReadMew(r io.Reader) error {
	var b [1]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return err
	}
	if b[0] == Cozy {
		return nil
	}
	if b[0] != Oops {
		return fmt.Errorf("nakis: odd reply head 0x%x", b[0])
	}
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return err
	}
	msg := make([]byte, int(h[1]))
	if _, err := io.ReadFull(r, msg); err != nil {
		return err
	}
	return &MewError{Code: h[0], Msg: string(msg)}
}

const (
	atyp4  = 1
	atyp6  = 4
	atypNm = 3
)

func GoodName(h string) bool {
	if len(h) == 0 || len(h) > 253 {
		return false
	}
	h = strings.TrimSuffix(h, ".")
	if h == "" {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
				continue
			}
			return false
		}
	}
	return true
}

func PackAddr(host string, port uint16) ([]byte, error) {
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() != "" {
			return nil, errors.New("nakis: zoned address not allowed")
		}
		ip = ip.Unmap()
		if ip.Is4() {
			a := ip.As4()
			b := make([]byte, 0, 7)
			b = append(b, atyp4)
			b = append(b, a[:]...)
			return binary.BigEndian.AppendUint16(b, port), nil
		}
		a := ip.As16()
		b := make([]byte, 0, 19)
		b = append(b, atyp6)
		b = append(b, a[:]...)
		return binary.BigEndian.AppendUint16(b, port), nil
	}
	if !GoodName(host) {
		return nil, errors.New("nakis: bad host")
	}
	b := make([]byte, 0, 4+len(host))
	b = append(b, atypNm, byte(len(host)))
	b = append(b, host...)
	return binary.BigEndian.AppendUint16(b, port), nil
}

func UnpackAddr(b []byte) (string, uint16, int, error) {
	if len(b) < 1 {
		return "", 0, 0, errors.New("nakis: short addr")
	}
	var host string
	var off int
	switch b[0] {
	case atyp4:
		if len(b) < 7 {
			return "", 0, 0, errors.New("nakis: short v4")
		}
		var a [4]byte
		copy(a[:], b[1:5])
		host = netip.AddrFrom4(a).String()
		off = 5
	case atyp6:
		if len(b) < 19 {
			return "", 0, 0, errors.New("nakis: short v6")
		}
		var a [16]byte
		copy(a[:], b[1:17])
		host = netip.AddrFrom16(a).String()
		off = 17
	case atypNm:
		if len(b) < 4 {
			return "", 0, 0, errors.New("nakis: short name")
		}
		n := int(b[1])
		if n == 0 || n > 253 || len(b) < 2+n+2 {
			return "", 0, 0, errors.New("nakis: bad name")
		}
		if !GoodName(string(b[2 : 2+n])) {
			return "", 0, 0, errors.New("nakis: bad host char")
		}
		host = string(b[2 : 2+n])
		off = 2 + n
	default:
		return "", 0, 0, fmt.Errorf("nakis: bad atyp %d", b[0])
	}
	if len(b) < off+2 {
		return "", 0, 0, errors.New("nakis: short port")
	}
	return host, binary.BigEndian.Uint16(b[off : off+2]), off + 2, nil
}

func PackPuff(host string, port uint16, data []byte) ([]byte, error) {
	a, err := PackAddr(host, port)
	if err != nil {
		return nil, err
	}
	b := make([]byte, 0, len(a)+len(data))
	b = append(b, a...)
	return append(b, data...), nil
}

func UnpackPuff(p []byte) (string, uint16, []byte, error) {
	host, port, n, err := UnpackAddr(p)
	if err != nil {
		return "", 0, nil, err
	}
	return host, port, p[n:], nil
}

func HostText(host string, port uint16) string {
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return "[" + host + "]:" + strconv.Itoa(int(port))
	}
	return host + ":" + strconv.Itoa(int(port))
}
