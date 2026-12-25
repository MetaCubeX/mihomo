//go:build !no_tsubasa

package outbound

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/tsubasa"
)

type Tsubasa struct {
	*Base
	ctx         context.Context
	cancel      context.CancelFunc
	config      *tsubasa.Config
	dialerProxy string

	mu      sync.Mutex
	session *tsubasaSession
}

type tsubasaSession struct {
	done   chan struct{}
	client *tsubasa.Client
	err    error
}

func NewTsubasa(option TsubasaOption) (*Tsubasa, error) {
	if strings.TrimSpace(option.Server) == "" || option.Port < 1 || option.Port > 65535 {
		return nil, errors.New("tsubasa: invalid server or port")
	}
	if option.Password == "" {
		return nil, errors.New("tsubasa: missing password")
	}
	if option.Transport != "" && option.Transport != "udp" {
		return nil, errors.New("tsubasa: only UDP transport is supported")
	}
	if option.ObfsPrefix != "" && option.ObfsPrefix != "none" && (option.ObfsPrefix != "tls" || !option.Obfs) {
		return nil, errors.New("tsubasa: obfs-prefix must be none or tls (requires obfs)")
	}
	if option.Paths < 1 || option.Paths > 16 {
		return nil, errors.New("tsubasa: paths must be between 1 and 16")
	}
	if option.MTU < 1200 || option.MTU > 65507 {
		return nil, errors.New("tsubasa: mtu must be between 1200 and 65507")
	}
	ctx, cancel := context.WithCancel(context.Background())
	t := &Tsubasa{
		Base: NewBase(BaseOption{
			Name:         option.Name,
			Addr:         net.JoinHostPort(option.Server, strconv.Itoa(option.Port)),
			Type:         C.Tsubasa,
			ProviderName: option.ProviderName,
			UDP:          option.UDP,
			Interface:    option.Interface,
			RoutingMark:  option.RoutingMark,
			Prefer:       option.IPVersion,
		}),
		ctx:         ctx,
		cancel:      cancel,
		dialerProxy: option.DialerProxy,
		config: &tsubasa.Config{
			Password:   option.Password,
			MTU:        option.MTU,
			Paths:      option.Paths,
			FEC:        option.FEC,
			Obfs:       option.Obfs,
			ObfsPrefix: option.ObfsPrefix,
		},
	}
	t.dialer = option.NewDialer(t.DialOptions())
	return t, nil
}

func (t *Tsubasa) ProxyInfo() C.ProxyInfo {
	info := t.Base.ProxyInfo()
	info.DialerProxy = t.dialerProxy
	return info
}

// 并发请求共享一次握手，单个请求超时只停止等待。已断开的会话由下一次请求重建。
func (t *Tsubasa) connect(ctx context.Context) (*tsubasa.Client, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	t.mu.Lock()
	if t.ctx.Err() != nil {
		t.mu.Unlock()
		return nil, net.ErrClosed
	}
	s := t.session
	if s == nil || (s.client != nil && s.client.Closed()) {
		s = &tsubasaSession{done: make(chan struct{})}
		t.session = s
		go t.start(s)
	}
	t.mu.Unlock()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-t.ctx.Done():
		return nil, net.ErrClosed
	case <-s.done:
		if t.ctx.Err() != nil {
			return nil, net.ErrClosed
		}
		return s.client, s.err
	}
}

func (t *Tsubasa) start(s *tsubasaSession) {
	ctx, cancel := context.WithTimeout(t.ctx, C.DefaultUDPTimeout)
	defer cancel()
	// 同一会话只解析一次，避免多个 UDP 路径连到不同的服务端。
	server, err := resolveUDPAddr(ctx, "udp", t.addr, t.prefer)
	var client *tsubasa.Client
	if err == nil {
		client, err = t.config.Dial(ctx, func(ctx context.Context) (net.Conn, error) {
			return t.dialer.DialContext(ctx, "udp", server.String())
		})
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	if err != nil {
		t.session = nil
	}
	s.client, s.err = client, err
	close(s.done)
}

func (t *Tsubasa) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	client, err := t.connect(ctx)
	if err != nil {
		return nil, err
	}
	conn, err := client.OpenStream(ctx, metadata.RemoteAddress())
	if err != nil {
		return nil, err
	}
	return NewConn(conn, t), nil
}

func (t *Tsubasa) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	if !t.SupportUDP() {
		return nil, C.ErrNotSupport
	}
	if err := t.ResolveUDP(ctx, metadata); err != nil {
		return nil, err
	}
	client, err := t.connect(ctx)
	if err != nil {
		return nil, err
	}
	pc, err := client.ListenPacket()
	if err != nil {
		return nil, err
	}
	return NewPacketConn(pc, t), nil
}

func (t *Tsubasa) Close() error {
	t.mu.Lock()
	t.cancel()
	s := t.session
	t.mu.Unlock()
	if s != nil {
		<-s.done
		if s.client != nil {
			s.client.Close()
		}
	}
	return nil
}
