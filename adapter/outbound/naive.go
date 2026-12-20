//go:build !no_naive && !(with_naive && with_naive_bridge && ((linux && !android && (((amd64 || arm64 || 386 || arm || riscv64 || loong64) && (cgo || with_purego)) || ((mipsle || (mips64le && !with_musl)) && cgo && !with_purego))) || (darwin && !ios && (amd64 || arm64) && (cgo || with_purego)) || (windows && with_purego && (amd64 || arm64))))

package outbound

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"strconv"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"

	"github.com/metacubex/naiveproxy-go"
	M "github.com/metacubex/sing/common/metadata"
	"github.com/metacubex/sing/common/uot"
)

type Naive struct {
	*Base
	client      *naiveproxy.Client
	dialerProxy string
	uotEnabled  bool
	uotVersion  uint8
}

type NaiveOption struct {
	BasicOption
	Name                string     `proxy:"name"`
	Server              string     `proxy:"server"`
	Port                int        `proxy:"port"`
	UserName            string     `proxy:"username,omitempty"`
	Password            string     `proxy:"password,omitempty"`
	Protocol            string     `proxy:"protocol,omitempty"`
	SNI                 string     `proxy:"sni,omitempty"`
	ECHOpts             ECHOptions `proxy:"ech-opts,omitempty"`
	InsecureConcurrency int        `proxy:"insecure-concurrency,omitempty"`
	ExtraHeaders        string     `proxy:"extra-headers,omitempty"`
	IdleTimeout         int        `proxy:"idle-timeout,omitempty"`
	TunnelTimeout       int        `proxy:"tunnel-timeout,omitempty"`
	CA                  string     `proxy:"ca,omitempty"`
	UDP                 bool       `proxy:"udp,omitempty"`
	UDPOverTCP          bool       `proxy:"udp-over-tcp,omitempty"`
	UDPOverTCPVersion   int        `proxy:"udp-over-tcp-version,omitempty"`
}

func NewNaive(option NaiveOption) (*Naive, error) {
	if option.InsecureConcurrency < 0 || option.InsecureConcurrency > math.MaxInt32 {
		return nil, errors.New("naive: invalid insecure-concurrency")
	}
	if option.IdleTimeout < 0 || option.IdleTimeout > math.MaxInt32 {
		return nil, errors.New("naive: invalid idle-timeout")
	}
	if option.TunnelTimeout < 0 || option.TunnelTimeout > math.MaxInt32 {
		return nil, errors.New("naive: invalid tunnel-timeout")
	}
	switch option.UDPOverTCPVersion {
	case uot.Version, uot.LegacyVersion:
	case 0:
		option.UDPOverTCPVersion = uot.LegacyVersion
	default:
		return nil, fmt.Errorf("naive: invalid udp-over-tcp-version: %d", option.UDPOverTCPVersion)
	}

	echConfig, err := option.ECHOpts.Parse()
	if err != nil {
		return nil, err
	}
	var roots []byte
	if option.CA != "" {
		roots = []byte(option.CA)
	}
	base := NewBase(BaseOption{
		Name:         option.Name,
		Addr:         net.JoinHostPort(option.Server, strconv.Itoa(option.Port)),
		Type:         C.Naive,
		ProviderName: option.ProviderName,
		UDP:          option.UDP && option.UDPOverTCP,
		TFO:          option.TFO,
		MPTCP:        option.MPTCP,
		Interface:    option.Interface,
		RoutingMark:  option.RoutingMark,
		Prefer:       option.IPVersion,
	})
	base.dialer = option.NewDialer(base.DialOptions())
	prefer := option.IPVersion
	cfg := naiveproxy.Config{
		Server:              option.Server,
		Port:                option.Port,
		Username:            option.UserName,
		Password:            option.Password,
		Protocol:            option.Protocol,
		ServerName:          option.SNI,
		InsecureConcurrency: option.InsecureConcurrency,
		ExtraHeaders:        option.ExtraHeaders,
		IdleTimeout:         time.Duration(option.IdleTimeout) * time.Second,
		TunnelTimeout:       time.Duration(option.TunnelTimeout) * time.Second,
		RootCAs:             roots,
		Dialer:              base.dialer,
		Resolve: func(ctx context.Context, host string) (netip.Addr, error) {
			return resolveIPWithResolver(ctx, host, prefer, resolver.ProxyServerHostResolver)
		},
	}
	if echConfig != nil {
		cfg.ResolveECH = echConfig.GetEncryptedClientHelloConfigList
	}
	client, err := naiveproxy.NewClient(cfg)
	if err != nil {
		return nil, err
	}
	return &Naive{
		Base:        base,
		client:      client,
		dialerProxy: option.DialerProxy,
		uotEnabled:  option.UDPOverTCP,
		uotVersion:  uint8(option.UDPOverTCPVersion),
	}, nil
}

func (n *Naive) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	conn, err := n.client.DialContext(ctx, "tcp", metadata.RemoteAddress())
	if err != nil {
		return nil, err
	}
	return NewConn(conn, n), nil
}

func (n *Naive) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	if !n.SupportUOT() {
		return nil, C.ErrNotSupport
	}
	if err := n.ResolveUDP(ctx, metadata); err != nil {
		return nil, err
	}

	target := uot.RequestDestination(n.uotVersion)
	conn, err := n.client.DialContext(ctx, "tcp", target.String())
	if err != nil {
		return nil, err
	}
	request := uot.Request{Destination: M.SocksaddrFrom(metadata.DstIP, metadata.DstPort)}
	if n.uotVersion == uot.LegacyVersion {
		return NewPacketConn(N.NewThreadSafePacketConn(uot.NewConn(conn, request)), n), nil
	}
	return NewPacketConn(N.NewThreadSafePacketConn(uot.NewLazyConn(conn, request)), n), nil
}

func (n *Naive) SupportUOT() bool {
	return n.uotEnabled
}

func (n *Naive) ProxyInfo() C.ProxyInfo {
	info := n.Base.ProxyInfo()
	info.DialerProxy = n.dialerProxy
	return info
}

func (n *Naive) Close() error { return n.client.Close() }
