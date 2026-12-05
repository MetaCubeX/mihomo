package nakis

import (
	"context"
	"net"
	"sync/atomic"
	"time"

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
	var tlsCfg *tls.Config
	if config.TLS {
		cfg, err := nakis.BuildServerTLS(nakis.TLSServerOptions{
			Certificate: config.Certificate,
			PrivateKey:  config.PrivateKey,
			ECHKey:      config.ECHKey,
		})
		if err != nil {
			return nil, err
		}
		cfg.Time = ntp.Now
		tlsCfg = cfg
	}
	srv, err := nakis.NewServer(nakis.ServerConfig{
		UUID:             config.UUID,
		TLS:              config.TLS,
		TLSConfig:        tlsCfg,
		HandshakeTimeout: time.Duration(config.HandshakeTimeout) * time.Second,
		IdleTimeout:      time.Duration(config.IdleTimeout) * time.Second,
		ShutdownTimeout:  time.Duration(config.ShutdownTimeout) * time.Second,
		HalfCloseTimeout: time.Duration(config.HalfCloseTimeout) * time.Second,
		MaxConns:         config.MaxConns,
		SendPack:         config.SendPack,
		SendTail:         config.SendTail,
		SendQuiet:        config.SendQuiet,
		UDP:              config.UDP,
		UDPJitter:        time.Duration(config.UDPJitter) * time.Millisecond,
		UDPIdleTimeout:   time.Duration(config.UDPIdleTimeout) * time.Second,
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

func (l *Listener) RawAddress() string {
	return l.config.Listen
}

func (l *Listener) Config() string {
	return l.config.String()
}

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
