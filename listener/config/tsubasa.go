package config

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/transport/tsubasa"
)

type TsubasaPeer struct {
	Username string `yaml:"username" json:"username"`
	Password string `yaml:"password" json:"password"`
	Refuse   string `yaml:"refuse,omitempty" json:"refuse,omitempty"`
}

func (p TsubasaPeer) Build() tsubasa.Peer {
	return tsubasa.Peer(p)
}

type TsubasaServer struct {
	Listen           string            `yaml:"listen" json:"listen"`
	Password         string            `yaml:"password" json:"password"`
	Users            map[string]string `yaml:"users" json:"users"`
	Refuse           map[string]string `yaml:"refuse" json:"refuse"`
	Peers            []TsubasaPeer     `yaml:"peers" json:"peers"`
	Idle             string            `yaml:"idle" json:"idle"`
	Window           string            `yaml:"window" json:"window"`
	Policy           string            `yaml:"policy" json:"policy"`
	ConnWindow       string            `yaml:"conn-window" json:"conn-window"`
	StreamWindow     string            `yaml:"stream-window" json:"stream-window"`
	StreamSendBuffer string            `yaml:"stream-send-buffer" json:"stream-send-buffer"`
	MaxRate          string            `yaml:"max-rate" json:"max-rate"`
	TailRepair       *bool             `yaml:"tail-repair" json:"tail-repair"`
	Reorder          *bool             `yaml:"reorder" json:"reorder"`
	ReorderHold      string            `yaml:"reorder-hold" json:"reorder-hold"`
	ReorderDepth     int               `yaml:"reorder-depth" json:"reorder-depth"`
	FECGen           int               `yaml:"fec-gen" json:"fec-gen"`
	FECMin           int               `yaml:"fec-min" json:"fec-min"`
	FECMax           int               `yaml:"fec-max" json:"fec-max"`
	FECFlush         string            `yaml:"fec-flush" json:"fec-flush"`
	FECAdapt         string            `yaml:"fec-adapt" json:"fec-adapt"`
	FECTarget        float64           `yaml:"fec-target" json:"fec-target"`
	MTU              int               `yaml:"mtu" json:"mtu"`
	FEC              bool              `yaml:"fec" json:"fec"`
	HARQ             *bool             `yaml:"harq" json:"harq"`
	CC               bool              `yaml:"cc" json:"cc"`
	ObfsPrefix       string            `yaml:"obfs-prefix" json:"obfs-prefix"`
	LookSite         string            `yaml:"look-site" json:"look-site"`
}

func (c TsubasaServer) Build() (tsubasa.Config, error) {
	config := tsubasa.Config{
		Password:     c.Password,
		Users:        c.Users,
		Refuse:       c.Refuse,
		Peers:        utils.Map(c.Peers, TsubasaPeer.Build),
		Window:       c.Window,
		Policy:       c.Policy,
		ReorderDepth: c.ReorderDepth,
		FECGen:       c.FECGen,
		FECMin:       c.FECMin,
		FECMax:       c.FECMax,
		FECTarget:    c.FECTarget,
		MTU:          c.MTU,
		FEC:          c.FEC,
		DisableHARQ:  c.HARQ != nil && !*c.HARQ,
		CC:           c.CC,
		Obfs:         c.ObfsPrefix != "",
		ObfsPrefix:   c.ObfsPrefix,
	}
	switch c.LookSite {
	case "", "auto", "none":
	default:
		host, port, err := net.SplitHostPort(c.LookSite)
		number, portErr := strconv.ParseUint(port, 10, 16)
		if err != nil || host == "" || len(host) > 255 || strings.ContainsAny(host, " \t\r\n\x00") || portErr != nil || number == 0 {
			return config, fmt.Errorf("tsubasa: invalid look-site address %q", c.LookSite)
		}
		config.LookSite = c.LookSite
	}
	if c.Idle != "" {
		idle, err := time.ParseDuration(c.Idle)
		if err != nil || idle < 0 {
			return config, fmt.Errorf("tsubasa: invalid idle duration %q", c.Idle)
		}
		config.Idle = idle
	}
	options := tsubasa.Options{
		ConnWindow:       c.ConnWindow,
		StreamWindow:     c.StreamWindow,
		StreamSendBuffer: c.StreamSendBuffer,
		MaxRate:          c.MaxRate,
		TailRepair:       c.TailRepair,
		Reorder:          c.Reorder,
		ReorderHold:      c.ReorderHold,
		FECFlush:         c.FECFlush,
		FECAdapt:         c.FECAdapt,
	}
	if err := options.Apply(&config); err != nil {
		return config, err
	}
	return config, nil
}
