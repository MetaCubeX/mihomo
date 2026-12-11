package outbound

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/nakis"
)

type Nakis struct {
	*Base
	option *NakisOption
	client *nakis.Client
}

type NakisOption struct {
	BasicOption
	Name           string     `proxy:"name"`
	Server         string     `proxy:"server"`
	Port           int        `proxy:"port"`
	UUID           string     `proxy:"uuid"`
	TLS            *bool      `proxy:"tls,omitempty"`
	SNI            string     `proxy:"sni,omitempty"`
	SkipCertVerify bool       `proxy:"skip-cert-verify,omitempty"`
	ALPN           []string   `proxy:"alpn,omitempty"`
	TLSPins        []string   `proxy:"tls-pins,omitempty"`
	Certificate    string     `proxy:"certificate,omitempty"`
	PrivateKey     string     `proxy:"private-key,omitempty"`
	ECHOpts        ECHOptions `proxy:"ech-opts,omitempty"`
	UDP            *bool      `proxy:"udp,omitempty"`
	Transport      string     `proxy:"transport,omitempty"`
	Security       string     `proxy:"security,omitempty"`
	WSPath         string     `proxy:"ws-path,omitempty"`
	WSHost         string     `proxy:"ws-host,omitempty"`
	AltServers     []string   `proxy:"alt-servers,omitempty"`

	RaceCount        int    `proxy:"race-count,omitempty"`
	PoolLo           int    `proxy:"pool-lo,omitempty"`
	PoolHi           int    `proxy:"pool-hi,omitempty"`
	PoolMaxAge       int    `proxy:"pool-max-age,omitempty"`
	PoolMaxUses      *int   `proxy:"pool-max-uses,omitempty"`
	DialTimeout      int    `proxy:"dial-timeout,omitempty"`
	HandshakeTimeout int    `proxy:"handshake-timeout,omitempty"`
	SendPack         int    `proxy:"send-pack,omitempty"`
	SendTail         *int   `proxy:"send-tail,omitempty"`
	SendQuiet        *int   `proxy:"send-quiet,omitempty"`
	ShapeUp          string `proxy:"shape-up,omitempty"`
	ShapeWait        int    `proxy:"shape-wait,omitempty"`
	HalfCloseTimeout int    `proxy:"half-close-timeout,omitempty"`
}

func (t *Nakis) DialContext(ctx context.Context, metadata *C.Metadata) (_ C.Conn, err error) {
	host := metadata.Host
	if host == "" && metadata.DstIP.IsValid() {
		host = metadata.DstIP.String()
	}
	if host == "" {
		return nil, errors.New("nakis: target has no address")
	}
	c, err := t.client.DialTCP(ctx, host, metadata.DstPort)
	if err != nil {
		return nil, err
	}
	return NewConn(c, t), nil
}

func (t *Nakis) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (_ C.PacketConn, err error) {
	pc, err := t.client.ListenPacket(ctx)
	if err != nil {
		return nil, err
	}
	return NewPacketConn(pc, t), nil
}

func (t *Nakis) SupportUOT() bool {
	return true
}

func (t *Nakis) ProxyInfo() C.ProxyInfo {
	info := t.Base.ProxyInfo()
	info.DialerProxy = t.option.DialerProxy
	return info
}

func (t *Nakis) Close() error {
	return t.client.Close()
}

func parseShape(text string) ([][2]int, error) {
	var out [][2]int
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
	return out, nil
}

func NewNakis(option NakisOption) (*Nakis, error) {
	if option.Server == "" {
		return nil, errors.New("nakis: server is required")
	}
	if option.Port <= 0 || option.Port > 65535 {
		return nil, fmt.Errorf("nakis: invalid port %d", option.Port)
	}
	addr := net.JoinHostPort(option.Server, strconv.Itoa(option.Port))
	udp := true
	if option.UDP != nil {
		udp = *option.UDP
	}
	outbound := &Nakis{
		Base: NewBase(BaseOption{
			Name:         option.Name,
			Addr:         addr,
			Type:         C.Nakis,
			ProviderName: option.ProviderName,
			UDP:          udp,
			TFO:          option.TFO,
			MPTCP:        option.MPTCP,
			Interface:    option.Interface,
			RoutingMark:  option.RoutingMark,
			Prefer:       option.IPVersion,
		}),
		option: &option,
	}
	outbound.dialer = option.NewDialer(outbound.DialOptions())

	useTLS := true
	if option.TLS != nil {
		useTLS = *option.TLS
	}
	sni := option.SNI
	if sni == "" && net.ParseIP(option.Server) == nil {
		sni = option.Server
	}
	servers := []string{addr}
	for _, alt := range option.AltServers {
		alt = strings.TrimSpace(alt)
		if alt == "" {
			continue
		}
		host, port, err := net.SplitHostPort(alt)
		if err != nil {
			return nil, fmt.Errorf("nakis: alt server %q: %w", alt, err)
		}
		servers = append(servers, net.JoinHostPort(host, port))
	}

	echConfig, err := option.ECHOpts.Parse()
	if err != nil {
		return nil, err
	}
	var echList func(ctx context.Context) ([]byte, error)
	if echConfig != nil {
		echList = func(ctx context.Context) ([]byte, error) {
			return echConfig.GetEncryptedClientHelloConfigList(ctx, sni)
		}
	}

	shape, err := parseShape(option.ShapeUp)
	if err != nil {
		return nil, err
	}
	race, lo, hi := option.RaceCount, option.PoolLo, option.PoolHi
	if race == 0 {
		race = 3
	}
	if lo == 0 {
		lo = 2
	}
	if hi == 0 {
		hi = 32
	}
	maxUses := 8
	if option.PoolMaxUses != nil {
		maxUses = *option.PoolMaxUses
	}
	maxAge := 45
	if option.PoolMaxAge != 0 {
		maxAge = option.PoolMaxAge
	}
	dialTO, handTO := option.DialTimeout, option.HandshakeTimeout
	if dialTO == 0 {
		dialTO = 8
	}
	if handTO == 0 {
		handTO = 10
	}
	pack := 20 * 1024
	if option.SendPack != 0 {
		pack = option.SendPack
	}
	tail, quiet := 512, 4
	if option.SendTail != nil {
		tail = *option.SendTail
	}
	if option.SendQuiet != nil {
		quiet = *option.SendQuiet
	}
	wait := 20
	if option.ShapeWait != 0 {
		wait = option.ShapeWait
	}
	half := 120
	if option.HalfCloseTimeout != 0 {
		half = option.HalfCloseTimeout
	}

	tr := option.Transport
	if tr == "" && strings.EqualFold(option.Security, "enc") {
		tr = "nudp"
	}
	cfg := nakis.ClientConfig{
		Server:           servers,
		UUID:             option.UUID,
		TLS:              useTLS,
		SNI:              sni,
		SkipVerify:       option.SkipCertVerify,
		Pins:             option.TLSPins,
		ALPN:             option.ALPN,
		Certificate:      option.Certificate,
		PrivateKey:       option.PrivateKey,
		ECH:              echList,
		DialContext:      outbound.dialer.DialContext,
		RaceCount:        race,
		PoolLo:           lo,
		PoolHi:           hi,
		PoolMaxAge:       time.Duration(maxAge) * time.Second,
		PoolMaxUses:      maxUses,
		DialTimeout:      time.Duration(dialTO) * time.Second,
		HandshakeTimeout: time.Duration(handTO) * time.Second,
		SendPack:         pack,
		SendTail:         tail,
		SendQuiet:        quiet,
		ShapeUp:          shape,
		ShapeWait:        time.Duration(wait) * time.Millisecond,
		HalfCloseTimeout: time.Duration(half) * time.Second,
		Transport:        tr,
		Security:         option.Security,
		WSPath:           option.WSPath,
		WSHost:           option.WSHost,
	}
	client, err := nakis.NewClient(cfg)
	if err != nil {
		return nil, err
	}
	outbound.client = client
	return outbound, nil
}
