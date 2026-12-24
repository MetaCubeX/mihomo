package nakis

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/metacubex/mihomo/transport/nakis/internal/paw"
)

const (
	DefaultMaxCarriers      = 32
	DefaultMaxStreamsClient = 128
	DefaultMaxStreamsServer = 1024
	DefaultWindow           = 256 << 10
	DefaultMaxWindow        = 8 << 20
	DefaultSendPackClient   = 20 << 10
	DefaultSendPackServer   = 32 << 10
	DefaultSendTail         = 512

	handshakeTimeout  = 10 * time.Second
	writeTimeout      = 30 * time.Second
	keepaliveInterval = 15 * time.Second
	halfCloseTimeout  = 120 * time.Second
	maxConnsDefault   = 4096
	handshakeSlots    = 128
	shutdownTimeout   = 20 * time.Second
	shutdownGrace     = 200 * time.Millisecond
	uotIdle           = 300 * time.Second
)

// ParseKey decodes the unified 32-byte Nakis key. Standard and URL-safe
// base64, padded or raw, are accepted; empty, wrong-length and all-zero keys
// are rejected by the same rules as the reference implementation.
func ParseKey(text string) ([]byte, error) {
	k, err := paw.Pick(text)
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), k[:]...), nil
}

// ValidateKey applies paw's key rules and wraps errors in the same context
// used by the config loader.
func ValidateKey(text string) error {
	if _, err := paw.Pick(text); err != nil {
		return fmt.Errorf("key: %w", err)
	}
	return nil
}

func ParseShape(text string) ([][2]int, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return nil, nil
	}
	var out [][2]int
	if strings.HasPrefix(text, "[") {
		if err := json.Unmarshal([]byte(text), &out); err != nil {
			return nil, err
		}
	} else {
		for _, item := range strings.Split(text, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			lo, hi, ok := strings.Cut(item, "-")
			if !ok {
				return nil, fmt.Errorf("shape-up range %q wants lo-hi", item)
			}
			a, err := strconv.Atoi(strings.TrimSpace(lo))
			if err != nil {
				return nil, err
			}
			b, err := strconv.Atoi(strings.TrimSpace(hi))
			if err != nil {
				return nil, err
			}
			out = append(out, [2]int{a, b})
		}
	}
	if err := checkShape(out); err != nil {
		return nil, err
	}
	return out, nil
}

func checkShape(plan [][2]int) error {
	if len(plan) > 8 {
		return errors.New("shape_up supports at most 8 ranges")
	}
	for _, r := range plan {
		if r[0] < 1 || r[1] < r[0] || r[1] > 16382 {
			return errors.New("shape_up range invalid")
		}
	}
	return nil
}

type uotAddr struct {
	host string
	port uint16
}

func (a uotAddr) Network() string { return "udp" }
func (a uotAddr) String() string  { return net.JoinHostPort(a.host, strconv.Itoa(int(a.port))) }

func addrOf(host string, port uint16) net.Addr {
	if ip, err := netip.ParseAddr(host); err == nil {
		return &net.UDPAddr{IP: net.IP(ip.AsSlice()), Port: int(port)}
	}
	return uotAddr{host: host, port: port}
}

func hostPortOf(addr net.Addr) (string, uint16, error) {
	if addr == nil {
		return "", 0, errors.New("nakis: nil udp address")
	}
	if ua, ok := addr.(*net.UDPAddr); ok {
		return ua.IP.String(), uint16(ua.Port), nil
	}
	host, portStr, err := net.SplitHostPort(addr.String())
	if err != nil {
		return "", 0, err
	}
	port, err := strconv.ParseUint(strings.TrimSpace(portStr), 10, 16)
	if err != nil {
		return "", 0, err
	}
	return host, uint16(port), nil
}
