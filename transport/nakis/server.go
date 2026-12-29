package nakis

import (
	"context"
	"errors"
	"net"
	"strings"
	"time"

	"github.com/metacubex/mihomo/transport/nakis/internal/config"
	"github.com/metacubex/mihomo/transport/nakis/internal/runtime"
	"github.com/metacubex/tls"
)

type ServerConfig struct {
	Key       string
	Security  string
	TLSConfig *tls.Config
	// Retained for API compatibility; the reference runtime uses fixed defaults.
	HandshakeTimeout time.Duration
	ShutdownTimeout  time.Duration
	MaxConns         int
	UOTIdleTimeout   time.Duration
	MaxStreams       int
	Window           int
	MaxWindow        int
	SendPack         int
	SendTail         int
	SendTailSet      bool // distinguishes explicit send-tail 0 from an omitted value
	ShapeUp          [][2]int
}

type Handler interface {
	HandleTCP(ctx context.Context, target string, conn net.Conn)
	HandleUDP(ctx context.Context, remote net.Addr, conn net.PacketConn)
}

type Server struct {
	lair *runtime.Lair
}

func NewServer(cfg ServerConfig) (*Server, error) {
	sc := config.CozyServer()
	sc.Listen = "127.0.0.1:1"
	sc.Key = cfg.Key
	if cfg.Security != "" {
		sc.Security = cfg.Security
	}
	if cfg.MaxStreams != 0 {
		sc.MaxStreams = cfg.MaxStreams
	}
	if cfg.Window != 0 {
		sc.Window = cfg.Window
	}
	if cfg.MaxWindow != 0 {
		sc.MaxWindow = cfg.MaxWindow
	}
	if cfg.SendPack != 0 {
		sc.SendPack = cfg.SendPack
	}
	if cfg.SendTailSet {
		sc.SendTail = cfg.SendTail
	} else if cfg.SendTail != 0 {
		sc.SendTail = cfg.SendTail
	}
	sc.ShapeUp = append([][2]int(nil), cfg.ShapeUp...)
	sc.TLSCert = "-"
	sc.TLSKey = "-"
	if strings.EqualFold(strings.TrimSpace(sc.Security), "enc") {
		sc.TLSCert = ""
		sc.TLSKey = ""
		sc.ECHKeys = nil
	}
	if err := sc.Tidy(); err != nil {
		return nil, err
	}
	tlsCfg := cfg.TLSConfig
	if sc.Security == "enc" {
		if tlsCfg != nil {
			return nil, errors.New("TLS fields are not supported with security \"enc\"")
		}
	} else if tlsCfg == nil {
		return nil, errors.New("nakis tls needs certificate and private-key")
	}
	sc.TLSCert = ""
	sc.TLSKey = ""
	lair, err := runtime.BurrowWithTLS(sc, mihomoLogger(), tlsCfg, nil)
	if err != nil {
		return nil, err
	}
	return &Server{lair: lair}, nil
}

func (s *Server) Serve(ctx context.Context, ln net.Listener, h Handler) error {
	if h == nil {
		return errors.New("nakis: nil handler")
	}
	s.lair.SetHandler(h)
	return s.lair.Serve(ctx, ln)
}
