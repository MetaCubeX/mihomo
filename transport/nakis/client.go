package nakis

import (
	"context"
	"encoding/base64"
	"net"
	"strings"
	"sync"

	"github.com/metacubex/mihomo/transport/nakis/internal/config"
	"github.com/metacubex/mihomo/transport/nakis/internal/runtime"
)

type ClientConfig struct {
	Server      []string
	Key         string
	Security    string
	SNI         string
	Pins        []string
	ECHConfig   []byte
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	DoH         []string

	MaxCarriers int
	MaxStreams  int
	Window      int
	MaxWindow   int
	SendPack    int
	SendTail    int
	SendTailSet bool // distinguishes explicit send-tail 0 from an omitted value
	ShapeUp     [][2]int
}

type Client struct {
	kitten *runtime.Kitten
	once   sync.Once
}

func NewClient(cfg ClientConfig) (*Client, error) {
	cc := config.CozyClient()
	cc.Server = strings.Join(cfg.Server, ",")
	cc.Key = cfg.Key
	if cfg.Security != "" {
		cc.Security = cfg.Security
	}
	cc.SNI = cfg.SNI
	cc.TLSPins = append([]string(nil), cfg.Pins...)
	if len(cfg.ECHConfig) > 0 {
		cc.ECHConfig = base64.StdEncoding.EncodeToString(cfg.ECHConfig)
	}
	cc.DoH = append([]string(nil), cfg.DoH...)
	if cfg.MaxCarriers != 0 {
		cc.MaxCarriers = cfg.MaxCarriers
	}
	if cfg.MaxStreams != 0 {
		cc.MaxStreams = cfg.MaxStreams
	}
	if cfg.Window != 0 {
		cc.Window = cfg.Window
	}
	if cfg.MaxWindow != 0 {
		cc.MaxWindow = cfg.MaxWindow
	}
	if cfg.SendPack != 0 {
		cc.SendPack = cfg.SendPack
	}
	if cfg.SendTailSet {
		cc.SendTail = cfg.SendTail
	} else if cfg.SendTail != 0 {
		cc.SendTail = cfg.SendTail
	}
	cc.ShapeUp = append([][2]int(nil), cfg.ShapeUp...)
	if err := cc.Tidy(); err != nil {
		return nil, err
	}
	var dial runtime.DialFunc
	if cfg.DialContext != nil {
		dial = runtime.DialFunc(cfg.DialContext)
	}
	kitten, err := runtime.HatchWithDialer(cc, mihomoLogger(), dial)
	if err != nil {
		return nil, err
	}
	kitten.Start()
	return &Client{kitten: kitten}, nil
}

func (c *Client) DialTCP(ctx context.Context, host string, port uint16) (net.Conn, error) {
	if c == nil || c.kitten == nil {
		return nil, net.ErrClosed
	}
	return c.kitten.DialTCP(ctx, host, port)
}

func (c *Client) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	if c == nil || c.kitten == nil {
		return nil, net.ErrClosed
	}
	st, err := c.kitten.OpenPuff(ctx)
	if err != nil {
		return nil, err
	}
	return newPuffPacketConn(st), nil
}

func (c *Client) Close() error {
	if c == nil {
		return nil
	}
	c.once.Do(func() {
		if c.kitten != nil {
			c.kitten.Shutdown(shutdownTimeout)
		}
	})
	return nil
}
