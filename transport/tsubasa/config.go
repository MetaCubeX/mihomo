package tsubasa

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/bits"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/exp/slices"
)

const (
	DefaultMTU       = 1452
	MaxClientPorts   = 8
	handshakeTimeout = 5 * time.Second
	keepAlive        = 15 * time.Second
	idleTimeout      = 2 * time.Minute
	sessionLifetime  = 24 * time.Hour
	maxWindowSize    = 1 << 40

	ipv4HeaderSize  = 20
	ipv6HeaderSize  = 40
	ipv4UDPOverhead = ipv4HeaderSize + 8
	maxPacketSize   = math.MaxUint16
	maxDatagram     = maxPacketSize - ipv4UDPOverhead
	maxPaths        = 16
	maxPorts        = 64
)

var (
	ErrNoStreams     = errors.New("tsubasa: peer does not support streams")
	ErrNoDatagrams   = errors.New("tsubasa: peer does not support datagrams on streams")
	ErrReset         = errors.New("tsubasa: stream reset by peer")
	errMalformed     = errors.New("tsubasa: malformed packet")
	errVersion       = errors.New("tsubasa: incompatible protocol version")
	errSessionClosed = errors.New("tsubasa: session closed")
)

// Config configures the outer UDP transport. The client selects the wire
// format and the server detects it on each authenticated handshake.
// FECGen through DisableHARQ apply only to group-based error correction.
type Config struct {
	// Shared by clients and servers.
	Password          string        // shared password, optional on servers with Users or Peers
	MTU               int           // maximum outer UDP payload in bytes (zero uses DefaultMTU)
	Idle              time.Duration // idle timeout for ordinary sessions (default 2m)
	Window            string        // IPv4 packet lengths to avoid (bytes including headers, e.g. "340-560")
	Policy            string        // datagram handling within Window ("auto", "padup" or "split")
	MaxRate           int64         // aggregate stream send rate in bits/s including headers (zero is unlimited)
	ConnWindow        uint64        // connection receive window in bytes (default 32 MiB on clients, 64 MiB on servers)
	StreamWindow      uint64        // per-stream receive window in bytes (default 1/4 of ConnWindow, growing up to 1/2)
	StreamSendBuffer  int           // per-stream send buffer in bytes (zero shares 8 MiB across writing TCP streams)
	DisableTailRepair bool          // disable proactive repairs at the end of a stream burst
	DisableReorder    bool          // skip datagram reordering except on clients with Paths > 1
	ReorderHold       time.Duration // maximum wait for a missing datagram (default 40ms)
	ReorderDepth      int           // datagram reorder window, rounded up to a power of two (default 256)
	FEC               bool          // enable datagram error correction, preferring sliding windows when supported
	FECGen            int           // source packets per FEC group (default 16)
	FECMin            int           // minimum repairs requested per group (zero allows repairs to pause)
	FECMax            int           // maximum repairs requested per group (default FECGen)
	FECFlush          time.Duration // maximum wait before closing a partial group (default 25ms)
	FECAdapt          time.Duration // base interval for adjusting requested repairs (default 2s)
	FECTarget         float64       // target fraction of packets still lost after group recovery (default 0.001)
	DisableHARQ       bool          // disable requests for extra repairs of incomplete FEC groups
	CC                bool          // send datagrams in stream packets under stream congestion control
	Obfs              bool          // enable client obfuscation (required for ObfsPrefix on either side)
	ObfsPrefix        string        // record prefix for outgoing obfuscated packets ("none" or "tls")

	// Client only.
	KeepAlive          time.Duration    // keepalive interval (default 15s, or 27s for QUIC, negative disables it)
	Look               string           // "quic" selects the QUIC wire format and excludes Obfs
	LookName           string           // preferred QUIC names separated by commas or whitespace (empty uses built-ins)
	TwoKeys            bool             // try distinct X25519 keys in the first QUIC ClientHello
	Rests              bool             // pause keepalives on idle QUIC sessions with no open streams
	DisableRenewFlows  bool             // reconnect the session instead of renewing a stalled QUIC flow
	Hop                time.Duration    // path rotation interval (default 15m for QUIC, otherwise off, negative disables it)
	Autotune           time.Duration    // how long to keep the lower-loss obfs prefix before retesting (zero disables tuning)
	DisableCalibration bool             // skip probes for UDP payload sizes that the path drops
	DisablePMTU        bool             // skip the maximum payload size search during calibration
	Calibration        Calibration      // probe sizes, repetitions and timing for packet size calibration
	Paths              int              // limit on paths carrying traffic per direction (1 to 16, default 1)
	Ports              []uint16         // restrict server ports to this list in place of the default and advertised ports
	Also               []netip.AddrPort // other IPs of this server (port zero follows the configured or advertised ports)
	// DialPath returns a dedicated UDP socket and its destination for a known server IP and port.
	// Without it, the client uses only ServerDialer.Dial.
	DialPath func(context.Context, netip.AddrPort) (net.PacketConn, net.Addr, error)

	// Server only.
	Users    map[string]string // one password per username
	Refuse   map[string]string // refusal reason for all credentials of a username, overriding Peer.Refuse
	Peers    []Peer            // individual credentials, allowing multiple passwords per username
	LookSite string            // fixed HTTP/3 host:port, or empty for the authenticated client's SNI on port 443
	// DialLookSite returns a UDP socket and destination for HTTP/3 sampling
	// and QUIC forwarding. A nil function disables both.
	DialLookSite func(context.Context, string) (net.PacketConn, net.Addr, error)
	// OnRefuse reports authenticated handshakes denied by Refuse or Peer.Refuse.
	// Calls from different listening sockets may overlap. A nil callback
	// leaves the refusal policy in effect without reporting it.
	OnRefuse func(from net.Addr, username, reason string)

	low, high int      // drop window derived from Window, in UDP payload bytes
	names     []string // preferred server names derived from LookName
}

func (c *Config) Validate() error {
	if err := validateUsers(c.Password, c.Users, c.Refuse, c.Peers); err != nil {
		return err
	}
	if c.MTU == 0 {
		c.MTU = DefaultMTU
	}
	if c.MTU < mtuFloor || c.MTU > maxDatagram || c.Look == "quic" && c.MTU < initialSize {
		return fmt.Errorf("tsubasa: mtu must be between %d and %d (at least %d for QUIC)", mtuFloor, maxDatagram, initialSize)
	}
	if err := c.validateSizes(); err != nil {
		return err
	}
	if err := c.Calibration.validate(c.MTU); err != nil {
		return err
	}
	if c.Idle < 0 || c.ReorderHold < 0 || c.ReorderDepth < 0 || c.ReorderDepth > 1<<16 {
		return errors.New("tsubasa: invalid idle, reorder-hold or reorder-depth")
	}
	if c.ReorderDepth > 0 {
		c.ReorderDepth = 1 << bits.Len(uint(c.ReorderDepth-1))
	}
	c.fecDefaults()
	if c.FECGen < 1 || c.FECGen > maxFECGroup || c.FECMin < 0 || c.FECMin > c.FECMax || c.FECMax > c.FECGen {
		return fmt.Errorf("tsubasa: expected 0 <= fec-min <= fec-max <= fec-gen (1 to %d)", maxFECGroup)
	}
	if c.FECFlush < 0 || c.FECAdapt < 0 {
		return errors.New("tsubasa: invalid fec-flush or fec-adapt interval")
	}
	if math.IsNaN(c.FECTarget) || c.FECTarget <= 0 || c.FECTarget >= 1 {
		return errors.New("tsubasa: invalid fec-target")
	}
	if c.MaxRate < 0 || c.ConnWindow != 0 && c.ConnWindow < 256<<10 || c.ConnWindow > maxWindowSize ||
		c.StreamWindow > maxWindowSize || c.StreamSendBuffer < 0 {
		return errors.New("tsubasa: invalid rate or stream buffer size")
	}
	if c.Paths == 0 {
		c.Paths = 1
	}
	if c.Paths < 1 || c.Paths > maxPaths {
		return fmt.Errorf("tsubasa: paths must be between 1 and %d", maxPaths)
	}
	if len(c.Ports) > MaxClientPorts {
		return fmt.Errorf("tsubasa: at most %d ports are allowed", MaxClientPorts)
	}
	for i, port := range c.Ports {
		if port == 0 || slices.Contains(c.Ports[:i], port) {
			return fmt.Errorf("tsubasa: invalid or duplicate port %d", port)
		}
	}
	for _, addr := range c.Also {
		if !addr.IsValid() || addr.Addr().IsUnspecified() || addr.Addr().IsMulticast() {
			return fmt.Errorf("tsubasa: invalid additional address %v", addr)
		}
	}
	if c.ObfsPrefix != "" && c.ObfsPrefix != "none" && c.ObfsPrefix != "tls" {
		return fmt.Errorf("tsubasa: unsupported obfs-prefix %q", c.ObfsPrefix)
	}
	if c.Autotune < 0 || (c.Autotune > 0 && !c.Obfs) {
		return errors.New("tsubasa: autotune requires obfs and a positive interval")
	}
	if c.ObfsPrefix != "" && !c.Obfs {
		return errors.New("tsubasa: obfs-prefix requires obfs")
	}
	c.names = nil
	switch c.Look {
	case "":
		if c.Rests {
			return errors.New("tsubasa: rests requires look: quic")
		}
		if c.LookName != "" {
			return errors.New("tsubasa: look-name requires look: quic")
		}
	case "quic":
		if c.Obfs {
			return errors.New("tsubasa: look and obfs are mutually exclusive")
		}
		c.names = strings.FieldsFunc(c.LookName, func(r rune) bool { return r == ',' || unicode.IsSpace(r) })
		if c.LookName != "" && len(c.names) == 0 {
			return errors.New("tsubasa: invalid look-name")
		}
		for _, name := range c.names {
			if !validServerName(name) {
				return fmt.Errorf("tsubasa: invalid look-name %q", name)
			}
		}
	default:
		return fmt.Errorf("tsubasa: unsupported look %q", c.Look)
	}
	return nil
}

func validServerName(s string) bool {
	if len(s) > 253 || net.ParseIP(s) != nil {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if r != '-' && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') {
				return false
			}
		}
	}
	return true
}

func checkTarget(address string) error {
	if len(address) > 255 {
		return errors.New("tsubasa: address too long")
	}
	target := strings.TrimPrefix(address, "udp:")
	host, port, err := net.SplitHostPort(target)
	if err != nil || host == "" || port == "" || len(port) > 5 || strings.ContainsAny(host, "\x00\r\n \t") {
		return &net.AddrError{Err: "invalid tsubasa destination", Addr: address}
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return &net.AddrError{Err: "invalid port", Addr: address}
	}
	if strings.Contains(host, ":") {
		if _, err := netip.ParseAddr(host); err != nil {
			return err
		}
	}
	return nil
}
