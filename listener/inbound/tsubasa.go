package inbound

import (
	"errors"
	"strings"

	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	LC "github.com/metacubex/mihomo/listener/config"
	"github.com/metacubex/mihomo/listener/tsubasa"
	"github.com/metacubex/mihomo/log"
)

type TsubasaOption struct {
	BaseOption
	Password         string            `inbound:"password,omitempty"`
	Users            map[string]string `inbound:"users,omitempty"`
	Refuse           map[string]string `inbound:"refuse,omitempty"`
	Peers            []TsubasaPeer     `inbound:"peers,omitempty"`
	Idle             string            `inbound:"idle,omitempty"`
	Window           string            `inbound:"window,omitempty"`
	Policy           string            `inbound:"policy,omitempty"`
	ConnWindow       string            `inbound:"conn-window,omitempty"`
	StreamWindow     string            `inbound:"stream-window,omitempty"`
	StreamSendBuffer string            `inbound:"stream-send-buffer,omitempty"`
	MaxRate          string            `inbound:"max-rate,omitempty"`
	TailRepair       *bool             `inbound:"tail-repair,omitempty"`
	Reorder          *bool             `inbound:"reorder,omitempty"`
	ReorderHold      string            `inbound:"reorder-hold,omitempty"`
	ReorderDepth     int               `inbound:"reorder-depth,omitempty"`
	FECGen           int               `inbound:"fec-gen,omitempty"`
	FECMin           int               `inbound:"fec-min,omitempty"`
	FECMax           int               `inbound:"fec-max,omitempty"`
	FECFlush         string            `inbound:"fec-flush,omitempty"`
	FECAdapt         string            `inbound:"fec-adapt,omitempty"`
	FECTarget        float64           `inbound:"fec-target,omitempty"`
	MTU              int               `inbound:"mtu,omitempty"`
	FEC              bool              `inbound:"fec,omitempty"`
	HARQ             *bool             `inbound:"harq,omitempty"`
	CC               bool              `inbound:"cc,omitempty"`
	ObfsPrefix       string            `inbound:"obfs-prefix,omitempty"`
	LookSite         string            `inbound:"look-site,omitempty"`
}

type TsubasaPeer struct {
	Username string `inbound:"username"`
	Password string `inbound:"password"`
	Refuse   string `inbound:"refuse,omitempty"`
}

func (p TsubasaPeer) Build() LC.TsubasaPeer {
	return LC.TsubasaPeer(p)
}

func (o TsubasaOption) Equal(config C.InboundConfig) bool {
	return optionToString(o) == optionToString(config)
}

type Tsubasa struct {
	*Base
	option *TsubasaOption
	config LC.TsubasaServer
	l      *tsubasa.Listener
}

func NewTsubasa(option *TsubasaOption) (*Tsubasa, error) {
	base, err := NewBase(&option.BaseOption)
	if err != nil {
		return nil, err
	}
	config := LC.TsubasaServer{
		Listen:           base.RawAddress(),
		Password:         option.Password,
		Users:            option.Users,
		Refuse:           option.Refuse,
		Peers:            utils.Map(option.Peers, TsubasaPeer.Build),
		Idle:             option.Idle,
		Window:           option.Window,
		Policy:           option.Policy,
		ConnWindow:       option.ConnWindow,
		StreamWindow:     option.StreamWindow,
		StreamSendBuffer: option.StreamSendBuffer,
		MaxRate:          option.MaxRate,
		TailRepair:       option.TailRepair,
		Reorder:          option.Reorder,
		ReorderHold:      option.ReorderHold,
		FECFlush:         option.FECFlush,
		FECAdapt:         option.FECAdapt,
		ReorderDepth:     option.ReorderDepth,
		FECGen:           option.FECGen,
		FECMin:           option.FECMin,
		FECMax:           option.FECMax,
		FECTarget:        option.FECTarget,
		MTU:              option.MTU,
		FEC:              option.FEC,
		HARQ:             option.HARQ,
		CC:               option.CC,
		ObfsPrefix:       option.ObfsPrefix,
		LookSite:         option.LookSite,
	}
	return &Tsubasa{
		Base:   base,
		option: option,
		config: config,
	}, nil
}

// Config implements constant.InboundListener
func (t *Tsubasa) Config() C.InboundConfig {
	return t.option
}

// UpdateConfig returns false when the listener needs to be recreated.
func (t *Tsubasa) UpdateConfig(config C.InboundConfig) bool {
	option, ok := config.(*TsubasaOption)
	if !ok || t.l == nil {
		return false
	}
	next := *t.option
	next.Users = option.Users
	next.Refuse = option.Refuse
	next.Peers = option.Peers
	if !next.Equal(option) {
		return false
	}
	peers := utils.Map(next.Peers, TsubasaPeer.Build)
	if err := t.l.UpdateUsers(next.Users, next.Refuse, peers...); err != nil {
		// Restarting with the same invalid credentials would drop the listener.
		log.Errorln("Tsubasa[%s] update users error: %s", t.Name(), err)
		return true
	}
	t.option = option
	t.config.Users = next.Users
	t.config.Refuse = next.Refuse
	t.config.Peers = peers
	return true
}

// Address implements constant.InboundListener
func (t *Tsubasa) Address() string {
	var addrList []string
	if t.l != nil {
		for _, addr := range t.l.AddrList() {
			addrList = append(addrList, addr.String())
		}
	}
	return strings.Join(addrList, ",")
}

// Listen implements constant.InboundListener
func (t *Tsubasa) Listen(tunnel C.Tunnel) error {
	if t.l != nil {
		return errors.New("tsubasa: already listening")
	}
	var err error
	t.l, err = tsubasa.New(t.config, t.ListenConfig(), tunnel, t.Additions()...)
	if err != nil {
		return err
	}
	log.Infoln("Tsubasa[%s] proxy listening at: %s", t.Name(), t.Address())
	return nil
}

// Close implements constant.InboundListener
func (t *Tsubasa) Close() error {
	if t.l == nil {
		return nil
	}
	err := t.l.Close()
	t.l = nil
	return err
}

var _ C.InboundListener = (*Tsubasa)(nil)
