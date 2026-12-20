package inbound

import (
	"fmt"
	"strings"

	C "github.com/metacubex/mihomo/constant"
	LC "github.com/metacubex/mihomo/listener/config"
	"github.com/metacubex/mihomo/listener/naive"
	"github.com/metacubex/mihomo/log"
)

type NaiveOption struct {
	BaseOption
	Users                AuthUsers `inbound:"users"`
	Certificate          string    `inbound:"certificate,omitempty"`
	PrivateKey           string    `inbound:"private-key,omitempty"`
	ClientAuthType       string    `inbound:"client-auth-type,omitempty"`
	ClientAuthCert       string    `inbound:"client-auth-cert,omitempty"`
	EchKey               string    `inbound:"ech-key,omitempty"`
	Network              []string  `inbound:"network,omitempty"`
	CongestionController string    `inbound:"congestion-controller,omitempty"`
	CWND                 int       `inbound:"cwnd,omitempty"`
	BBRProfile           string    `inbound:"bbr-profile,omitempty"`
}

func (o NaiveOption) Equal(config C.InboundConfig) bool {
	return optionToString(o) == optionToString(config)
}

type Naive struct {
	*Base
	config *NaiveOption
	server LC.NaiveServer
	l      C.MultiAddrListener
}

func NewNaive(options *NaiveOption) (*Naive, error) {
	base, err := NewBase(&options.BaseOption)
	if err != nil {
		return nil, err
	}
	users := make(map[string]string, len(options.Users))
	for _, user := range options.Users {
		if _, ok := users[user.Username]; ok {
			return nil, fmt.Errorf("naive: duplicate username %q", user.Username)
		}
		users[user.Username] = user.Password
	}
	server := LC.NaiveServer{
		Enable:               true,
		Listen:               base.RawAddress(),
		Users:                users,
		Certificate:          options.Certificate,
		PrivateKey:           options.PrivateKey,
		ClientAuthType:       options.ClientAuthType,
		ClientAuthCert:       options.ClientAuthCert,
		EchKey:               options.EchKey,
		Network:              options.Network,
		CongestionController: options.CongestionController,
		CWND:                 options.CWND,
		BBRProfile:           options.BBRProfile,
	}
	return &Naive{Base: base, config: options, server: server}, nil
}

func (n *Naive) Config() C.InboundConfig {
	return n.config
}

func (n *Naive) Address() string {
	var addresses []string
	if n.l != nil {
		for _, addr := range n.l.AddrList() {
			// TCP and QUIC may share the same address.
			if len(addresses) == 0 || addresses[len(addresses)-1] != addr.String() {
				addresses = append(addresses, addr.String())
			}
		}
	}
	return strings.Join(addresses, ",")
}

func (n *Naive) Listen(tunnel C.Tunnel) error {
	l, err := naive.New(n.server, n.ListenConfig(), tunnel, n.Additions()...)
	if err != nil {
		return err
	}
	n.l = l
	log.Infoln("Naive[%s] proxy listening at: %s", n.Name(), n.Address())
	return nil
}

func (n *Naive) Close() error {
	if n.l == nil {
		return nil
	}
	return n.l.Close()
}

var _ C.InboundListener = (*Naive)(nil)
