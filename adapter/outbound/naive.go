//go:build !no_naive

package outbound

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/component/ca"
	"github.com/metacubex/mihomo/component/ech"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/ntp"
	"github.com/metacubex/mihomo/transport/tuic/common"

	"github.com/metacubex/naiveproxy-go"
	"github.com/metacubex/quic-go"
	M "github.com/metacubex/sing/common/metadata"
	"github.com/metacubex/sing/common/uot"
	"github.com/metacubex/tls"
)

type Naive struct {
	*Base
	client      *naiveproxy.Client
	dialerProxy string
	uotEnabled  bool
	uotVersion  uint8

	echConfig          *ech.Config
	echConfigList      atomic.Pointer[[]byte] // the last one a session was made with
	echPlaceholderUsed atomic.Bool
	echProbe           func(ctx context.Context, configList []byte) error
}

type NaiveOption struct {
	BasicOption
	Name                string     `proxy:"name"`
	Server              string     `proxy:"server"`
	Port                int        `proxy:"port"`
	UserName            string     `proxy:"username,omitempty"`
	Password            string     `proxy:"password,omitempty"`
	Protocol            string     `proxy:"protocol,omitempty"`
	SNI                 string     `proxy:"sni,omitempty"`
	ECHOpts             ECHOptions `proxy:"ech-opts,omitempty"`
	InsecureConcurrency int        `proxy:"insecure-concurrency,omitempty"`
	ExtraHeaders        string     `proxy:"extra-headers,omitempty"`
	IdleTimeout         int        `proxy:"idle-timeout,omitempty"`
	TunnelTimeout       int        `proxy:"tunnel-timeout,omitempty"`
	CA                  string     `proxy:"ca,omitempty"`
	UDP                 bool       `proxy:"udp,omitempty"`
	UDPOverTCP          bool       `proxy:"udp-over-tcp,omitempty"`
	UDPOverTCPVersion   int        `proxy:"udp-over-tcp-version,omitempty"`
}

func NewNaive(option NaiveOption) (*Naive, error) {
	if option.InsecureConcurrency < 0 || option.InsecureConcurrency > math.MaxInt32 {
		return nil, errors.New("naive: invalid insecure-concurrency")
	}
	if option.IdleTimeout < 0 || option.IdleTimeout > math.MaxInt32 {
		return nil, errors.New("naive: invalid idle-timeout")
	}
	if option.TunnelTimeout < 0 || option.TunnelTimeout > math.MaxInt32 {
		return nil, errors.New("naive: invalid tunnel-timeout")
	}
	switch option.UDPOverTCPVersion {
	case uot.Version, uot.LegacyVersion:
	case 0:
		option.UDPOverTCPVersion = uot.LegacyVersion
	default:
		return nil, fmt.Errorf("naive: invalid udp-over-tcp-version: %d", option.UDPOverTCPVersion)
	}

	addr := net.JoinHostPort(option.Server, strconv.Itoa(option.Port))
	echConfig, err := option.ECHOpts.Parse(addr)
	if err != nil {
		return nil, err
	}
	var roots []byte
	if option.CA != "" {
		roots = []byte(option.CA)
	}
	if echConfig != nil {
		echConfig.BoringSSL = true
		// what it trusts with its own certificates must not change other nodes' ECH config
		echConfig.Server += "\x00" + option.CA
	}
	base := NewBase(BaseOption{
		Name:         option.Name,
		Addr:         addr,
		Type:         C.Naive,
		ProviderName: option.ProviderName,
		UDP:          option.UDP && option.UDPOverTCP,
		TFO:          option.TFO,
		MPTCP:        option.MPTCP,
		Interface:    option.Interface,
		RoutingMark:  option.RoutingMark,
		Prefer:       option.IPVersion,
	})
	base.dialer = option.NewDialer(base.DialOptions())
	prefer := option.IPVersion
	cfg := naiveproxy.Config{
		Server:              option.Server,
		Port:                option.Port,
		Username:            option.UserName,
		Password:            option.Password,
		Protocol:            option.Protocol,
		ServerName:          option.SNI,
		InsecureConcurrency: option.InsecureConcurrency,
		ExtraHeaders:        option.ExtraHeaders,
		IdleTimeout:         time.Duration(option.IdleTimeout) * time.Second,
		TunnelTimeout:       time.Duration(option.TunnelTimeout) * time.Second,
		RootCAs:             roots,
		Dialer:              base.dialer,
		Resolve: func(ctx context.Context, host string) (netip.Addr, error) {
			return resolveIPWithResolver(ctx, host, prefer, resolver.ProxyServerHostResolver)
		},
	}
	n := &Naive{
		Base:        base,
		dialerProxy: option.DialerProxy,
		uotEnabled:  option.UDPOverTCP,
		uotVersion:  uint8(option.UDPOverTCPVersion),
		echConfig:   echConfig,
	}
	if echConfig != nil {
		cfg.ResolveECH = n.resolveECH
		n.echProbe = n.newECHProbe(option, roots)
	}
	n.client, err = naiveproxy.NewClient(cfg)
	if err != nil {
		return nil, err
	}
	return n, nil
}

// resolveECH returns the ECHConfigList for a new session and remembers it for echProbe.
func (n *Naive) resolveECH(ctx context.Context, serverName string) ([]byte, error) {
	configList, err := n.echConfig.ResolveConfigList(ctx, serverName)
	if err != nil {
		return nil, err
	}
	n.echConfigList.Store(&configList)
	if n.echConfig.IsPlaceholder(configList) {
		n.echPlaceholderUsed.Store(true)
	}
	return configList, nil
}

// saveECHConfig is called after a successful dial. If the session was made with the placeholder,
// naive has got the server's ECH config but does not report it: ask for it once more, so that
// later sessions neither wait for DNS nor are rejected.
func (n *Naive) saveECHConfig() {
	if n.echPlaceholderUsed.Swap(false) {
		configList := *n.echConfigList.Load()
		go func() { _ = n.echProbe(context.Background(), configList) }()
	}
}

// naive handles ECH in its own TLS stack: over TCP it retries a rejected handshake with the
// server's retry_configs, but neither reports them nor caches them, and over QUIC it does not
// retry at all. When a dial fails because the server rejected the ECH config, a handshake made
// with our TLS stack gets and verifies the server's retry_configs, which are then cached
// (ResolveECH uses them from then on) and the dial is made again by adapter.Proxy.
func (n *Naive) handleECHError(ctx context.Context, err error) error {
	if n.echProbe == nil || err == nil || !isNaiveECHRejection(err) {
		return err
	}
	var configList []byte
	if used := n.echConfigList.Load(); used != nil {
		configList = *used
	}
	probeErr := n.echProbe(ctx, configList)
	if ech.IsRetryConfigsUpdated(probeErr) {
		return fmt.Errorf("%w (%w)", err, probeErr)
	}
	if probeErr == nil {
		// The config in use now is accepted: the dial was made with an older one, before
		// another connection (or node) received retry_configs. Dial again with the new one.
		return ech.RetryConfigsUpdated(err)
	}
	return err
}

func isNaiveECHRejection(err error) bool {
	// naiveproxy-go exports no error types; these are its (Chromium's) names for a rejected ECH config
	message := err.Error()
	return strings.Contains(message, "ECH_REJECTED") || strings.Contains(message, "ECH_NOT_NEGOTIATED")
}

func (n *Naive) newECHProbe(option NaiveOption, roots []byte) func(ctx context.Context, configList []byte) error {
	serverName := option.SNI
	if serverName == "" {
		serverName = option.Server
	}
	rootCAs := ca.GetCertPool()
	if roots != nil {
		rootCAs = x509.NewCertPool()
		rootCAs.AppendCertsFromPEM(roots)
	}
	isQUIC := option.Protocol == "quic"
	return func(ctx context.Context, configList []byte) error {
		ctx, cancel := context.WithTimeout(ctx, C.DefaultTLSTimeout)
		defer cancel()
		if len(configList) == 0 { // never without ECH
			return errors.New("no ECH config")
		}
		tlsConfig := &tls.Config{ServerName: serverName, RootCAs: rootCAs, Time: ntp.Now, EncryptedClientHelloConfigList: configList}
		if isQUIC {
			tlsConfig.NextProtos = []string{"h3"}
			_, quicConn, err := common.DialQuic(ctx, n.addr, n.DialOptions(), n.dialer, tlsConfig, &quic.Config{}, common.DialQuicOption{})
			if err != nil {
				return n.echConfig.HandleHandshakeError(tlsConfig, err)
			}
			return quicConn.CloseWithError(0, "")
		}
		tlsConfig.NextProtos = []string{"h2"}
		conn, err := n.dialer.DialContext(ctx, "tcp", n.addr)
		if err != nil {
			return err
		}
		defer conn.Close()
		if err = tls.Client(conn, tlsConfig).HandshakeContext(ctx); err != nil {
			return n.echConfig.HandleHandshakeError(tlsConfig, err)
		}
		return nil
	}
}

func (n *Naive) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	conn, err := n.client.DialContext(ctx, "tcp", metadata.RemoteAddress())
	if err != nil {
		return nil, n.handleECHError(ctx, err)
	}
	n.saveECHConfig()
	return NewConn(conn, n), nil
}

func (n *Naive) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	if !n.SupportUOT() {
		return nil, C.ErrNotSupport
	}
	if err := n.ResolveUDP(ctx, metadata); err != nil {
		return nil, err
	}

	target := uot.RequestDestination(n.uotVersion)
	conn, err := n.client.DialContext(ctx, "tcp", target.String())
	if err != nil {
		return nil, n.handleECHError(ctx, err)
	}
	n.saveECHConfig()
	request := uot.Request{Destination: M.SocksaddrFrom(metadata.DstIP, metadata.DstPort)}
	if n.uotVersion == uot.LegacyVersion {
		return NewPacketConn(N.NewThreadSafePacketConn(uot.NewConn(conn, request)), n), nil
	}
	return NewPacketConn(N.NewThreadSafePacketConn(uot.NewLazyConn(conn, request)), n), nil
}

func (n *Naive) SupportUOT() bool {
	return n.uotEnabled
}

func (n *Naive) ProxyInfo() C.ProxyInfo {
	info := n.Base.ProxyInfo()
	info.DialerProxy = n.dialerProxy
	return info
}

func (n *Naive) Close() error { return n.client.Close() }
