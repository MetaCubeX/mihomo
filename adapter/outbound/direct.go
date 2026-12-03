package outbound

import (
	"context"
	"fmt"
	"net"
	"strconv"

	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/loopback"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
)

type Direct struct {
	*Base
	loopBack *loopback.Detector
}

type DirectOption struct {
	BasicOption
	Name string `proxy:"name"`
}

// DialContext implements C.ProxyAdapter
func (d *Direct) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	if err := d.loopBack.CheckConn(metadata); err != nil {
		return nil, err
	}
	opts := d.DialOptions()
	address := metadata.RemoteAddress()
	if host := d.resolveHost(metadata); host != "" {
		r, err := d.hostResolver(metadata)
		if err != nil {
			return nil, err
		}
		opts = append(opts, dialer.WithResolver(r))
		address = net.JoinHostPort(host, strconv.Itoa(int(metadata.DstPort)))
	}
	c, err := dialer.DialContext(ctx, "tcp", address, opts...)
	if err != nil {
		return nil, err
	}
	return d.loopBack.NewConn(NewConn(c, d)), nil
}

// ListenPacketContext implements C.ProxyAdapter
func (d *Direct) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	if err := d.loopBack.CheckPacketConn(metadata); err != nil {
		return nil, err
	}
	if err := d.ResolveUDP(ctx, metadata); err != nil {
		return nil, err
	}
	pc, err := dialer.NewDialer(d.DialOptions()...).ListenPacket(ctx, "udp", "", metadata.AddrPort())
	if err != nil {
		return nil, err
	}
	return d.loopBack.NewPacketConn(NewPacketConn(pc, d)), nil
}

func (d *Direct) ResolveUDP(ctx context.Context, metadata *C.Metadata) error {
	host := d.resolveHost(metadata)
	if host == "" {
		return nil
	}
	r, err := d.hostResolver(metadata)
	if err != nil {
		return err
	}
	if host != "" && (d.useSystemDNS(metadata) || !metadata.Resolved() || r != resolver.DefaultResolver) {
		ip, err := resolveIPWithResolver(ctx, host, d.prefer, r)
		if err != nil {
			return fmt.Errorf("can't resolve ip: %w", err)
		}
		metadata.DstIP = ip
	}
	return nil
}

func (d *Direct) useSystemDNS(metadata *C.Metadata) bool {
	return d.Type() == C.Direct && !metadata.DNSUseConfigured
}

func (d *Direct) hostResolver(metadata *C.Metadata) (resolver.Resolver, error) {
	if !d.useSystemDNS(metadata) {
		return resolver.DirectHostResolver, nil
	}
	if resolver.DirectSystemResolver == nil {
		return nil, fmt.Errorf("DIRECT system DNS is not initialized")
	}
	return resolver.DirectSystemResolver, nil
}

func (d *Direct) resolveHost(metadata *C.Metadata) string {
	if metadata.Host != "" {
		return metadata.Host
	}
	if d.useSystemDNS(metadata) {
		return metadata.DirectDNSHost
	}
	return ""
}

func (d *Direct) IsL3Protocol(metadata *C.Metadata) bool {
	return true // tell DNSDialer don't send domain to DialContext, avoid lookback to DefaultResolver
}

func NewDirectWithOption(option DirectOption) *Direct {
	return &Direct{
		Base: NewBase(BaseOption{
			Name:         option.Name,
			Type:         C.Direct,
			ProviderName: option.ProviderName,
			UDP:          true,
			TFO:          option.TFO,
			MPTCP:        option.MPTCP,
			Interface:    option.Interface,
			RoutingMark:  option.RoutingMark,
			Prefer:       option.IPVersion,
		}),
		loopBack: loopback.NewDetector(),
	}
}

func NewDirect() *Direct {
	return &Direct{
		Base: NewBase(BaseOption{
			Name:   "DIRECT",
			Type:   C.Direct,
			UDP:    true,
			Prefer: C.DualStack,
		}),
		loopBack: loopback.NewDetector(),
	}
}

func NewCompatible() *Direct {
	return &Direct{
		Base: NewBase(BaseOption{
			Name:   "COMPATIBLE",
			Type:   C.Compatible,
			UDP:    true,
			Prefer: C.DualStack,
		}),
		loopBack: loopback.NewDetector(),
	}
}
