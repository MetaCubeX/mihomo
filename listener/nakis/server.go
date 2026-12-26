package nakis

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync/atomic"

	"github.com/metacubex/mihomo/adapter/inbound"
	C "github.com/metacubex/mihomo/constant"
	LC "github.com/metacubex/mihomo/listener/config"
	"github.com/metacubex/mihomo/listener/sing"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/ntp"
	"github.com/metacubex/mihomo/transport/nakis"
	"github.com/metacubex/mihomo/transport/socks5"

	"github.com/metacubex/sing/common/bufio"
	M "github.com/metacubex/sing/common/metadata"
	"github.com/metacubex/tls"
)

type Listener struct {
	config    LC.NakisServer
	listener  net.Listener
	handler   *sing.ListenerHandler
	additions []inbound.Addition
	closed    atomic.Bool
}

func New(config LC.NakisServer, lc C.InboundListenConfig, tunnel C.Tunnel, additions ...inbound.Addition) (*Listener, error) {
	if len(additions) == 0 {
		additions = []inbound.Addition{
			inbound.WithInName("DEFAULT-NAKIS"),
			inbound.WithSpecialRules(""),
		}
	}
	security := strings.ToLower(strings.TrimSpace(config.Security))
	if security == "" {
		security = "tls"
	}
	if security != "tls" && security != "enc" {
		return nil, fmt.Errorf("security must be \"tls\" or \"enc\", got %q", config.Security)
	}
	var tlsCfg *tls.Config
	if security == "enc" {
		if config.Certificate != "" || config.PrivateKey != "" || config.ECHKey != "" {
			return nil, errors.New("TLS fields are not supported with security \"enc\"")
		}
	} else {
		var err error
		tlsCfg, err = nakis.BuildServerTLS(nakis.TLSServerOptions{
			Certificate: config.Certificate,
			PrivateKey:  config.PrivateKey,
			ECHKey:      config.ECHKey,
		})
		if err != nil {
			return nil, err
		}
		tlsCfg.Time = ntp.Now
	}
	shape, err := nakis.ParseShape(config.ShapeUp)
	if err != nil {
		return nil, err
	}
	srv, err := nakis.NewServer(nakis.ServerConfig{
		Key:         config.Key,
		Security:    security,
		TLSConfig:   tlsCfg,
		MaxStreams:  config.MaxStreams,
		Window:      config.Window,
		MaxWindow:   config.MaxWindow,
		SendPack:    config.SendPack,
		SendTail:    config.SendTail,
		SendTailSet: true,
		ShapeUp:     shape,
	})
	if err != nil {
		return nil, err
	}
	h, err := sing.NewListenerHandler(sing.ListenerConfig{
		Tunnel:    tunnel,
		Type:      C.NAKIS,
		Additions: additions,
	})
	if err != nil {
		return nil, err
	}
	ln, err := lc.Listen(context.Background(), "tcp", config.Listen)
	if err != nil {
		return nil, err
	}
	l := &Listener{
		config:    config,
		listener:  ln,
		handler:   h,
		additions: additions,
	}
	go func() {
		if err := srv.Serve(context.Background(), ln, l); err != nil && !l.closed.Load() {
			log.Errorln("[Nakis] server stopped: %v", err)
		}
	}()
	return l, nil
}

func (l *Listener) Close() error {
	if l.closed.Swap(true) {
		return nil
	}
	return l.listener.Close()
}

func (l *Listener) Address() string {
	if l.listener == nil {
		return ""
	}
	return l.listener.Addr().String()
}

func (l *Listener) RawAddress() string { return l.config.Listen }
func (l *Listener) Config() string     { return l.config.String() }

func (l *Listener) HandleTCP(ctx context.Context, target string, conn net.Conn) {
	addr := socks5.ParseAddr(target)
	if addr == nil {
		log.Warnln("[Nakis] invalid target %q", target)
		_ = conn.Close()
		return
	}
	l.handler.HandleSocket(addr, conn, l.additions...)
}

func (l *Listener) HandleUDP(ctx context.Context, remote net.Addr, conn net.PacketConn) {
	pc := bufio.NewPacketConn(conn)
	meta := M.Metadata{
		Source:      M.SocksaddrFromNet(remote),
		Destination: M.Socksaddr{},
	}
	_ = l.handler.NewPacketConnection(ctx, pc, meta)
}
