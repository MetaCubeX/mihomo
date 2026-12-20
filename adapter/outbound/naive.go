//go:build !no_naive

package outbound

import (
	"context"
	"errors"
	"math"
	"net"
	"net/netip"
	"strconv"
	"time"

	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"

	"github.com/metacubex/naiveproxy-go"
)

type Naive struct {
	*Base
	client      *naiveproxy.Client
	dialerProxy string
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
	return &Naive{Base: base, client: client, dialerProxy: option.DialerProxy}, nil
}

func (n *Naive) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	conn, err := n.client.DialContext(ctx, "tcp", metadata.RemoteAddress())
	if err != nil {
		return nil, err
	}
	return NewConn(conn, n), nil
}

func (n *Naive) ProxyInfo() C.ProxyInfo {
	info := n.Base.ProxyInfo()
	info.DialerProxy = n.dialerProxy
	return info
}

func (n *Naive) Close() error { return n.client.Close() }
