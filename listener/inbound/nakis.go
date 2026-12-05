package inbound

import (
	"errors"
	"strings"

	C "github.com/metacubex/mihomo/constant"
	LC "github.com/metacubex/mihomo/listener/config"
	"github.com/metacubex/mihomo/listener/nakis"
	"github.com/metacubex/mihomo/log"
)

type NakisOption struct {
	BaseOption
	UUID             string `inbound:"uuid"`
	TLS              *bool  `inbound:"tls,omitempty"`
	Certificate      string `inbound:"certificate,omitempty"`
	PrivateKey       string `inbound:"private-key,omitempty"`
	ECHKey           string `inbound:"ech-key,omitempty"`
	UDP              *bool  `inbound:"udp,omitempty"`
	HandshakeTimeout int    `inbound:"handshake-timeout,omitempty"`
	IdleTimeout      int    `inbound:"idle-timeout,omitempty"`
	ShutdownTimeout  int    `inbound:"shutdown-timeout,omitempty"`
	HalfCloseTimeout int    `inbound:"half-close-timeout,omitempty"`
	MaxConns         int    `inbound:"max-conns,omitempty"`
	SendPack         int    `inbound:"send-pack,omitempty"`
	SendTail         *int   `inbound:"send-tail,omitempty"`
	SendQuiet        *int   `inbound:"send-quiet,omitempty"`
	UDPJitter        *int   `inbound:"udp-jitter,omitempty"`
	UDPIdleTimeout   int    `inbound:"udp-idle-timeout,omitempty"`
}

func (o NakisOption) Equal(config C.InboundConfig) bool {
	return optionToString(o) == optionToString(config)
}

type Nakis struct {
	*Base
	config    *NakisOption
	listeners []*nakis.Listener
	server    LC.NakisServer
}

func NewNakis(options *NakisOption) (*Nakis, error) {
	if options.UUID == "" {
		return nil, errors.New("nakis inbound requires uuid")
	}
	base, err := NewBase(&options.BaseOption)
	if err != nil {
		return nil, err
	}
	tlsOn, udp := true, true
	if options.TLS != nil {
		tlsOn = *options.TLS
	}
	if options.UDP != nil {
		udp = *options.UDP
	}
	sendPack := 32 << 10
	if options.SendPack != 0 {
		sendPack = options.SendPack
	}
	tail, quiet, jitter := 512, 4, 8
	if options.SendTail != nil {
		tail = *options.SendTail
	}
	if options.SendQuiet != nil {
		quiet = *options.SendQuiet
	}
	if options.UDPJitter != nil {
		jitter = *options.UDPJitter
	}
	handshake, idle, drainTO, half := options.HandshakeTimeout, options.IdleTimeout, options.ShutdownTimeout, options.HalfCloseTimeout
	if handshake == 0 {
		handshake = 10
	}
	if idle == 0 {
		idle = 120
	}
	if drainTO == 0 {
		drainTO = 20
	}
	if half == 0 {
		half = 120
	}
	udpIdle := options.UDPIdleTimeout
	if udpIdle == 0 {
		udpIdle = 300
	}
	if tlsOn && (options.Certificate == "" || options.PrivateKey == "") {
		return nil, errors.New("nakis tls needs certificate and private-key")
	}
	return &Nakis{
		Base:   base,
		config: options,
		server: LC.NakisServer{
			Enable:           true,
			Listen:           base.RawAddress(),
			UUID:             options.UUID,
			TLS:              tlsOn,
			Certificate:      options.Certificate,
			PrivateKey:       options.PrivateKey,
			ECHKey:           options.ECHKey,
			HandshakeTimeout: handshake,
			IdleTimeout:      idle,
			ShutdownTimeout:  drainTO,
			HalfCloseTimeout: half,
			MaxConns:         options.MaxConns,
			SendPack:         sendPack,
			SendTail:         tail,
			SendQuiet:        quiet,
			UDP:              udp,
			UDPJitter:        jitter,
			UDPIdleTimeout:   udpIdle,
		},
	}, nil
}

func (n *Nakis) Config() C.InboundConfig {
	return n.config
}

func (n *Nakis) Address() string {
	var addrList []string
	for _, l := range n.listeners {
		addrList = append(addrList, l.Address())
	}
	return strings.Join(addrList, ",")
}

func (n *Nakis) Listen(tunnel C.Tunnel) error {
	var errs []error
	lc := n.ListenConfig()
	for _, addr := range strings.Split(n.RawAddress(), ",") {
		conf := n.server
		conf.Listen = addr
		l, err := nakis.New(conf, lc, tunnel, n.Additions()...)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		n.listeners = append(n.listeners, l)
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	log.Infoln("Nakis[%s] inbound listening at: %s", n.Name(), n.Address())
	return nil
}

func (n *Nakis) Close() error {
	var errs []error
	for _, l := range n.listeners {
		if err := l.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	return nil
}

var _ C.InboundListener = (*Nakis)(nil)
