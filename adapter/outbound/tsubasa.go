package outbound

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/dialer"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/tsubasa"
)

type Tsubasa struct {
	*Base

	option *TsubasaOption
	client *tsubasa.Client
}

type TsubasaOption struct {
	BasicOption
	Name              string   `proxy:"name"`
	Server            string   `proxy:"server"`
	Servers           []string `proxy:"servers,omitempty"`
	Port              int      `proxy:"port,omitempty"`
	Ports             string   `proxy:"ports,omitempty"`
	Password          string   `proxy:"password"`
	UDP               bool     `proxy:"udp,omitempty"`
	KeepAlive         string   `proxy:"keepalive,omitempty"`
	Hello             string   `proxy:"hello,omitempty"`
	Window            string   `proxy:"window,omitempty"`
	Policy            string   `proxy:"policy,omitempty"`
	ConnWindow        string   `proxy:"conn-window,omitempty"`
	StreamWindow      string   `proxy:"stream-window,omitempty"`
	StreamSendBuffer  string   `proxy:"stream-send-buffer,omitempty"`
	MaxRate           string   `proxy:"max-rate,omitempty"`
	TailRepair        *bool    `proxy:"tail-repair,omitempty"`
	Reorder           *bool    `proxy:"reorder,omitempty"`
	ReorderHold       string   `proxy:"reorder-hold,omitempty"`
	ReorderDepth      int      `proxy:"reorder-depth,omitempty"`
	FECGen            int      `proxy:"fec-gen,omitempty"`
	FECMin            int      `proxy:"fec-min,omitempty"`
	FECMax            int      `proxy:"fec-max,omitempty"`
	FECFlush          string   `proxy:"fec-flush,omitempty"`
	FECAdapt          string   `proxy:"fec-adapt,omitempty"`
	FECTarget         float64  `proxy:"fec-target,omitempty"`
	MTU               int      `proxy:"mtu,omitempty"`
	Calibrate         *bool    `proxy:"calibrate,omitempty"`
	CalibrateSizes    []int    `proxy:"calibrate-sizes,omitempty"`
	CalibrateMin      int      `proxy:"calibrate-min,omitempty"`
	CalibrateMax      int      `proxy:"calibrate-max,omitempty"`
	CalibrateRepeat   int      `proxy:"calibrate-repeat,omitempty"`
	CalibrateTimeout  string   `proxy:"calibrate-timeout,omitempty"`
	CalibrateInterval string   `proxy:"calibrate-interval,omitempty"`
	PMTU              *bool    `proxy:"pmtu,omitempty"`
	Paths             int      `proxy:"paths,omitempty"`
	Also              []string `proxy:"also,omitempty"`
	FEC               bool     `proxy:"fec,omitempty"`
	HARQ              *bool    `proxy:"harq,omitempty"`
	CC                bool     `proxy:"cc,omitempty"`
	Obfs              bool     `proxy:"obfs,omitempty"`
	ObfsPrefix        string   `proxy:"obfs-prefix,omitempty"`
	Autotune          string   `proxy:"autotune,omitempty"`
	Look              string   `proxy:"look,omitempty"`
	LookName          string   `proxy:"look-name,omitempty"`
	RenewFlows        *bool    `proxy:"renew-flows,omitempty"`
	Rests             bool     `proxy:"rests,omitempty"`
	Hop               string   `proxy:"hop,omitempty"`
}

func (t *Tsubasa) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	conn, err := t.client.DialContext(ctx, "tcp", metadata.RemoteAddress())
	if err != nil {
		return nil, err
	}
	return NewConn(conn, t), nil
}

func (t *Tsubasa) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	if err := t.ResolveUDP(ctx, metadata); err != nil {
		return nil, err
	}
	pc, err := t.client.ListenPacket(ctx)
	if err != nil {
		return nil, err
	}
	return NewPacketConn(pc, t), nil
}

func (t *Tsubasa) dialUDP(server string) tsubasa.DialFunc {
	return func(ctx context.Context) (net.PacketConn, net.Addr, error) {
		ctx, cancel := context.WithTimeout(ctx, dialer.DefaultUDPTimeout)
		defer cancel()
		addr, err := resolveUDPAddr(ctx, "udp", server, t.prefer)
		if err != nil {
			return nil, nil, fmt.Errorf("resolve tsubasa server: %w", err)
		}
		return t.dialPath(ctx, addr.AddrPort())
	}
}

func (t *Tsubasa) dialPath(ctx context.Context, addr netip.AddrPort) (net.PacketConn, net.Addr, error) {
	pc, err := t.dialer.ListenPacket(ctx, "udp", "", addr)
	if err != nil {
		return nil, nil, err
	}
	return pc, net.UDPAddrFromAddrPort(addr), nil
}

// Close implements C.ProxyAdapter
func (t *Tsubasa) Close() error {
	return t.client.Close()
}

// ProxyInfo implements C.ProxyAdapter
func (t *Tsubasa) ProxyInfo() C.ProxyInfo {
	info := t.Base.ProxyInfo()
	info.DialerProxy = t.option.DialerProxy
	return info
}

func NewTsubasa(option TsubasaOption) (*Tsubasa, error) {
	var ports []uint16
	if option.Ports != "" {
		ranges, err := utils.NewUnsignedRanges[uint16](option.Ports)
		if err != nil || len(ranges) != 1+strings.Count(option.Ports, ",")+strings.Count(option.Ports, "/") {
			return nil, fmt.Errorf("tsubasa: invalid ports %q", option.Ports)
		}
		ranges.Range(func(port uint16) bool {
			ports = append(ports, port)
			return len(ports) <= tsubasa.MaxClientPorts
		})
	}
	if option.Server == "" || option.Port < 0 || option.Port > 65535 || option.Port == 0 && len(ports) == 0 {
		return nil, errors.New("tsubasa: invalid server or port")
	}
	if len(ports) != 0 {
		option.Port = int(ports[0])
	}

	addr := net.JoinHostPort(option.Server, strconv.Itoa(option.Port))
	outbound := &Tsubasa{
		Base: NewBase(BaseOption{
			Name:         option.Name,
			Addr:         addr,
			Type:         C.Tsubasa,
			ProviderName: option.ProviderName,
			UDP:          option.UDP,
			Interface:    option.Interface,
			RoutingMark:  option.RoutingMark,
			Prefer:       option.IPVersion,
		}),
		option: &option,
	}
	outbound.dialer = option.NewDialer(outbound.DialOptions())

	var autotune time.Duration
	if option.Autotune != "" {
		interval, err := time.ParseDuration(option.Autotune)
		if err != nil {
			return nil, fmt.Errorf("tsubasa: invalid autotune interval: %w", err)
		}
		autotune = interval
	}
	hop, err := tsubasa.ParseInterval(option.Hop)
	if err != nil {
		return nil, fmt.Errorf("tsubasa: hop: %w", err)
	}
	keepAlive, err := tsubasa.ParseInterval(option.KeepAlive)
	if err != nil {
		return nil, fmt.Errorf("tsubasa: keepalive: %w", err)
	}
	if option.Hello != "" && (option.Look != "quic" || option.Hello != "browser") {
		return nil, errors.New("tsubasa: hello must be browser with look: quic")
	}
	var also []netip.AddrPort
	for _, address := range option.Also {
		addr, err := netip.ParseAddrPort(address)
		if err == nil && addr.Port() == 0 {
			return nil, fmt.Errorf("tsubasa: invalid additional port %q", address)
		}
		if err != nil {
			ip, err := netip.ParseAddr(address)
			if err != nil {
				return nil, fmt.Errorf("tsubasa: invalid additional address %q", address)
			}
			addr = netip.AddrPortFrom(ip, 0)
		}
		also = append(also, netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port()))
	}
	config := tsubasa.Config{
		Window:             option.Window,
		Policy:             option.Policy,
		ReorderDepth:       option.ReorderDepth,
		FECGen:             option.FECGen,
		FECMin:             option.FECMin,
		FECMax:             option.FECMax,
		FECTarget:          option.FECTarget,
		KeepAlive:          keepAlive,
		TwoKeys:            option.Hello == "browser",
		Password:           option.Password,
		MTU:                option.MTU,
		DisableCalibration: option.Calibrate != nil && !*option.Calibrate,
		Calibration: tsubasa.Calibration{
			Sizes:   option.CalibrateSizes,
			MinWire: option.CalibrateMin,
			MaxWire: option.CalibrateMax,
			Repeat:  option.CalibrateRepeat,
		},
		DisablePMTU:       option.PMTU != nil && !*option.PMTU,
		Paths:             option.Paths,
		Ports:             ports,
		Also:              also,
		DialPath:          outbound.dialPath,
		FEC:               option.FEC,
		DisableHARQ:       option.HARQ != nil && !*option.HARQ,
		CC:                option.CC,
		Obfs:              option.Obfs,
		ObfsPrefix:        option.ObfsPrefix,
		Autotune:          autotune,
		Look:              option.Look,
		LookName:          option.LookName,
		DisableRenewFlows: option.RenewFlows != nil && !*option.RenewFlows,
		Rests:             option.Rests,
		Hop:               hop,
	}
	if option.CalibrateTimeout != "" {
		config.Calibration.RoundTimeout, err = time.ParseDuration(option.CalibrateTimeout)
		if err != nil {
			return nil, fmt.Errorf("tsubasa: calibrate-timeout: %w", err)
		}
	}
	if option.CalibrateInterval != "" {
		config.Calibration.Interval, err = time.ParseDuration(option.CalibrateInterval)
		if err != nil {
			return nil, fmt.Errorf("tsubasa: calibrate-interval: %w", err)
		}
	}
	options := tsubasa.Options{
		ConnWindow:       option.ConnWindow,
		StreamWindow:     option.StreamWindow,
		StreamSendBuffer: option.StreamSendBuffer,
		MaxRate:          option.MaxRate,
		TailRepair:       option.TailRepair,
		Reorder:          option.Reorder,
		ReorderHold:      option.ReorderHold,
		FECFlush:         option.FECFlush,
		FECAdapt:         option.FECAdapt,
	}
	if err := options.Apply(&config); err != nil {
		return nil, err
	}
	servers := []tsubasa.ServerDialer{{Dial: outbound.dialUDP(addr), Port: uint16(option.Port)}}
	for _, server := range option.Servers {
		host, port, err := net.SplitHostPort(server)
		number, parseErr := strconv.ParseUint(port, 10, 16)
		if err != nil || host == "" || parseErr != nil || number == 0 {
			return nil, fmt.Errorf("tsubasa: invalid fallback server %q", server)
		}
		if len(ports) != 0 {
			number = uint64(ports[0])
			server = net.JoinHostPort(host, strconv.Itoa(option.Port))
		}
		servers = append(servers, tsubasa.ServerDialer{Dial: outbound.dialUDP(server), Port: uint16(number)})
	}
	client, err := tsubasa.NewClient(config, servers)
	if err != nil {
		return nil, err
	}
	outbound.client = client
	return outbound, nil
}
