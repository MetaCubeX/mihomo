package outbound

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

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
	Name       string     `proxy:"name"`
	Server     string     `proxy:"server"`
	Port       int        `proxy:"port"`
	Key        string     `proxy:"key"`
	Security   string     `proxy:"security,omitempty"`
	SNI        string     `proxy:"sni,omitempty"`
	TLSPins    []string   `proxy:"tls-pins,omitempty"`
	ECHOpts    ECHOptions `proxy:"ech-opts,omitempty"`
	AltServers []string   `proxy:"alt-servers,omitempty"`
	DoH        []string   `proxy:"doh,omitempty"`

	MaxCarriers int    `proxy:"max-carriers,omitempty"`
	MaxStreams  int    `proxy:"max-streams,omitempty"`
	Window      int    `proxy:"window,omitempty"`
	MaxWindow   int    `proxy:"max-window,omitempty"`
	SendPack    int    `proxy:"send-pack,omitempty"`
	SendTail    *int   `proxy:"send-tail,omitempty"`
	ShapeUp     string `proxy:"shape-up,omitempty"`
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

func (t *Nakis) SupportUOT() bool { return true }

func (t *Nakis) ProxyInfo() C.ProxyInfo {
	info := t.Base.ProxyInfo()
	info.DialerProxy = t.option.DialerProxy
	return info
}

func (t *Nakis) Close() error { return t.client.Close() }

func NewNakis(option NakisOption) (*Nakis, error) {
	if option.Server == "" {
		return nil, errors.New("nakis: server is required")
	}
	if option.Port <= 0 || option.Port > 65535 {
		return nil, fmt.Errorf("nakis: invalid port %d", option.Port)
	}
	if err := nakis.ValidateKey(option.Key); err != nil {
		return nil, err
	}
	addr := net.JoinHostPort(option.Server, strconv.Itoa(option.Port))
	outbound := &Nakis{
		Base: NewBase(BaseOption{
			Name:         option.Name,
			Addr:         addr,
			Type:         C.Nakis,
			ProviderName: option.ProviderName,
			UDP:          true,
			TFO:          option.TFO,
			MPTCP:        option.MPTCP,
			Interface:    option.Interface,
			RoutingMark:  option.RoutingMark,
			Prefer:       option.IPVersion,
		}),
		option: &option,
	}
	outbound.dialer = option.NewDialer(outbound.DialOptions())
	var servers []string
	servers = append(servers, addr)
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
	shape, err := nakis.ParseShape(option.ShapeUp)
	if err != nil {
		return nil, err
	}
	echConfig, err := option.ECHOpts.Parse()
	if err != nil {
		return nil, err
	}
	security := strings.ToLower(strings.TrimSpace(option.Security))
	if security == "enc" && (option.SNI != "" || len(option.TLSPins) > 0 || echConfig != nil) {
		return nil, errors.New("TLS fields are not supported with security \"enc\"")
	}
	var echRaw []byte
	if echConfig != nil {
		if option.SNI == "" {
			return nil, errors.New("ech needs \"sni\"")
		}
		if echRaw, err = echConfig.GetEncryptedClientHelloConfigList(context.Background(), option.SNI); err != nil {
			return nil, err
		}
	}
	tail := 512
	if option.SendTail != nil {
		tail = *option.SendTail
	}
	client, err := nakis.NewClient(nakis.ClientConfig{
		Server:      servers,
		Key:         option.Key,
		Security:    option.Security,
		SNI:         option.SNI,
		Pins:        option.TLSPins,
		ECHConfig:   echRaw,
		DialContext: outbound.dialer.DialContext,
		DoH:         option.DoH,
		MaxCarriers: option.MaxCarriers,
		MaxStreams:  option.MaxStreams,
		Window:      option.Window,
		MaxWindow:   option.MaxWindow,
		SendPack:    option.SendPack,
		SendTail:    tail,
		SendTailSet: true,
		ShapeUp:     shape,
	})
	if err != nil {
		return nil, err
	}
	outbound.client = client
	return outbound, nil
}
