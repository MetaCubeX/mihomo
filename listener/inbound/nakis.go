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
	UUID        string   `inbound:"uuid"`
	Certificate string   `inbound:"certificate,omitempty"`
	PrivateKey  string   `inbound:"private-key,omitempty"`
	ECHKey      string   `inbound:"ech-key,omitempty"`
	MaxStreams  int      `inbound:"max-streams,omitempty"`
	Window      int      `inbound:"window,omitempty"`
	MaxWindow   int      `inbound:"max-window,omitempty"`
	SendPack    int      `inbound:"send-pack,omitempty"`
	SendTail    *int     `inbound:"send-tail,omitempty"`
	ShapeUp     [][2]int `inbound:"shape-up,omitempty"`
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
	if options.Certificate == "" || options.PrivateKey == "" {
		return nil, errors.New("nakis tls needs certificate and private-key")
	}
	sendPack := 32 << 10
	if options.SendPack != 0 {
		sendPack = options.SendPack
	}
	tail := 512
	if options.SendTail != nil {
		tail = *options.SendTail
	}
	return &Nakis{
		Base:   base,
		config: options,
		server: LC.NakisServer{
			Enable:      true,
			Listen:      base.RawAddress(),
			UUID:        options.UUID,
			Certificate: options.Certificate,
			PrivateKey:  options.PrivateKey,
			ECHKey:      options.ECHKey,
			MaxStreams:  options.MaxStreams,
			Window:      options.Window,
			MaxWindow:   options.MaxWindow,
			SendPack:    sendPack,
			SendTail:    tail,
			ShapeUp:     options.ShapeUp,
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
