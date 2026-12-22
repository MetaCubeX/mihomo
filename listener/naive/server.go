package naive

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/adapter/inbound"
	"github.com/metacubex/mihomo/common/sockopt"
	"github.com/metacubex/mihomo/component/ca"
	"github.com/metacubex/mihomo/component/ech"
	C "github.com/metacubex/mihomo/constant"
	LC "github.com/metacubex/mihomo/listener/config"
	"github.com/metacubex/mihomo/listener/sing"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/ntp"
	tuic "github.com/metacubex/mihomo/transport/tuic/common"

	"github.com/metacubex/http"
	"github.com/metacubex/quic-go"
	"github.com/metacubex/quic-go/http3"
	"github.com/metacubex/randv2"
	"github.com/metacubex/tls"
)

const (
	maxHeaderBytes = 64 << 10
	idleTimeout    = 3 * time.Minute
)

type Listener struct {
	config        LC.NaiveServer
	listeners     []net.Listener
	udpListeners  []net.PacketConn
	quicListeners []*quic.Listener
	httpServer    *http.Server
	h3Server      *http3.Server
	handler       *sing.ListenerHandler
	closeOnce     sync.Once

	// HTTP/1 CONNECT takes ownership of the socket from http.Server.
	mu       sync.Mutex
	hijacked map[net.Conn]struct{}
}

func New(config LC.NaiveServer, lc C.InboundListenConfig, tunnel C.Tunnel, additions ...inbound.Addition) (sl *Listener, err error) {
	if len(additions) == 0 {
		additions = []inbound.Addition{
			inbound.WithInName("DEFAULT-NAIVE"),
			inbound.WithSpecialRules(""),
		}
	}

	if len(config.Users) == 0 {
		return nil, errors.New("naive: at least one user is required")
	}
	for name := range config.Users {
		if name == "" || strings.Contains(name, ":") {
			return nil, errors.New("naive: username must be nonempty and cannot contain a colon")
		}
	}

	tlsConfig := &tls.Config{
		Time:       ntp.Now,
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"h2", "http/1.1"},
	}
	if config.Certificate != "" && config.PrivateKey != "" {
		certLoader, err := ca.NewTLSKeyPairLoader(config.Certificate, config.PrivateKey)
		if err != nil {
			return nil, err
		}
		tlsConfig.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return certLoader()
		}

		if config.EchKey != "" {
			err = ech.LoadECHKey(config.EchKey, tlsConfig)
			if err != nil {
				return nil, err
			}
		}
	} else if config.Certificate != "" || config.PrivateKey != "" {
		return nil, errors.New("naive: certificate and private-key must be set together")
	} else if config.EchKey != "" || config.ClientAuthType != "" || config.ClientAuthCert != "" {
		return nil, errors.New("naive: ECH and client authentication require TLS")
	}
	tlsConfig.ClientAuth = ca.ClientAuthTypeFromString(config.ClientAuthType)
	if tlsConfig.ClientAuth == tls.NoClientCert {
		if config.ClientAuthType != "" {
			return nil, fmt.Errorf("naive: invalid client-auth-type %q", config.ClientAuthType)
		}
		if config.ClientAuthCert != "" {
			tlsConfig.ClientAuth = tls.RequireAndVerifyClientCert
		}
	}
	if tlsConfig.ClientAuth == tls.VerifyClientCertIfGiven || tlsConfig.ClientAuth == tls.RequireAndVerifyClientCert {
		if config.ClientAuthCert == "" {
			return nil, errors.New("naive: client-auth-cert is required for client certificate verification")
		}
		pool, err := ca.LoadCertificates(config.ClientAuthCert)
		if err != nil {
			return nil, err
		}
		if pool.Equal(x509.NewCertPool()) {
			return nil, errors.New("naive: client-auth-cert contains no certificates")
		}
		tlsConfig.ClientCAs = pool
	}

	// Using sing handler can automatically handle UoT
	handler, err := sing.NewListenerHandler(sing.ListenerConfig{
		Tunnel:    tunnel,
		Type:      C.NAIVE,
		Additions: additions,
	})
	if err != nil {
		return nil, err
	}
	sl = &Listener{
		config:   config,
		handler:  handler,
		hijacked: make(map[net.Conn]struct{}),
	}

	if len(config.Network) == 0 {
		config.Network = []string{"tcp"}
	}
	listenTCP, listenUDP := false, false
	for _, network := range config.Network {
		switch strings.ToLower(network) {
		case "tcp":
			listenTCP = true
		case "udp":
			listenUDP = true
		default:
			return nil, fmt.Errorf("naive: unsupported network %q", network)
		}
	}
	if listenUDP && tlsConfig.GetCertificate == nil {
		return nil, errors.New("naive: QUIC requires a certificate and private-key")
	}

	for _, addr := range strings.Split(config.Listen, ",") {
		var (
			tcpListener net.Listener
			udpConn     net.PacketConn
		)
		switch {
		case listenTCP && listenUDP:
			tcpListener, udpConn, err = listenTCPAndUDP(lc, addr)
		case listenTCP:
			tcpListener, err = lc.Listen(context.Background(), "tcp", addr)
		case listenUDP:
			udpConn, err = lc.ListenPacket(context.Background(), "udp", addr)
		}
		if err != nil {
			_ = sl.Close()
			return nil, err
		}

		if tcpListener != nil {
			if tlsConfig.GetCertificate != nil {
				tcpListener = tls.NewListener(tcpListener, tlsConfig)
			}
			sl.listeners = append(sl.listeners, tcpListener)
		}
		if udpConn != nil {
			if err := sockopt.UDPReuseaddr(udpConn); err != nil {
				log.Warnln("Failed to Reuse UDP Address: %s", err)
			}
			sl.udpListeners = append(sl.udpListeners, udpConn)

			quicListener, err := quic.Listen(udpConn, http3.ConfigureTLSConfig(tlsConfig), &quic.Config{
				MaxIdleTimeout: idleTimeout,
			})
			if err != nil {
				_ = sl.Close()
				return nil, err
			}
			sl.quicListeners = append(sl.quicListeners, quicListener)
		}
	}

	// Start serving only after all configured ports have been bound.
	if listenTCP {
		sl.httpServer = &http.Server{
			Handler:           sl,
			ReadHeaderTimeout: 10 * time.Second,
			MaxHeaderBytes:    maxHeaderBytes,
			IdleTimeout:       idleTimeout,
		}
		for _, lis := range sl.listeners {
			go func(lis net.Listener) {
				if err := sl.httpServer.Serve(lis); err != nil && !errors.Is(err, http.ErrServerClosed) {
					log.Warnln("Naive HTTP server on %s: %s", lis.Addr(), err)
				}
			}(lis)
		}
	}
	if listenUDP {
		sl.h3Server = &http3.Server{
			Handler:        sl,
			MaxHeaderBytes: maxHeaderBytes,
			IdleTimeout:    idleTimeout,
			ConnContext: func(ctx context.Context, conn *quic.Conn) context.Context {
				tuic.SetCongestionController(conn, config.CongestionController, config.CWND, config.BBRProfile)
				return ctx
			},
		}
		for _, lis := range sl.quicListeners {
			go func(lis *quic.Listener) {
				if err := sl.h3Server.ServeListener(lis); err != nil && !errors.Is(err, http.ErrServerClosed) {
					log.Warnln("Naive HTTP/3 server on %s: %s", lis.Addr(), err)
				}
			}(lis)
		}
	}
	return sl, nil
}

func listenTCPAndUDP(lc C.InboundListenConfig, addr string) (net.Listener, net.PacketConn, error) {
	host, port, _ := net.SplitHostPort(addr)
	for attempt := 0; ; attempt++ {
		ln, err := lc.Listen(context.Background(), "tcp", addr)
		if attempt == 0 && err != nil {
			return nil, nil, err
		}
		if err == nil {
			var pc net.PacketConn
			pc, err = lc.ListenPacket(context.Background(), "udp", ln.Addr().String())
			if err == nil {
				return ln, pc, nil
			}
			_ = ln.Close()
		}
		// An ephemeral TCP port may be occupied or reserved for UDP.
		// Some systems allocate sequentially across entire reserved ranges.
		var opErr *net.OpError
		if port != "0" || attempt >= 16 || !errors.As(err, &opErr) {
			return nil, nil, err
		}
		addr = net.JoinHostPort(host, strconv.Itoa(49152+randv2.IntN(16384)))
	}
}

func (l *Listener) Close() error {
	var retErr error
	l.closeOnce.Do(func() {
		l.mu.Lock()
		conns := l.hijacked
		l.hijacked = nil
		l.mu.Unlock()
		for conn := range conns {
			_ = conn.Close()
		}

		if l.httpServer != nil {
			retErr = l.httpServer.Close()
		}
		if l.h3Server != nil {
			if err := l.h3Server.Close(); err != nil {
				retErr = err
			}
		}
		for _, lis := range l.listeners {
			if err := lis.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				retErr = err
			}
		}
		for _, lis := range l.quicListeners {
			if err := lis.Close(); err != nil {
				retErr = err
			}
		}
		for _, lis := range l.udpListeners {
			if err := lis.Close(); err != nil {
				retErr = err
			}
		}
	})
	return retErr
}

func (l *Listener) Config() string {
	return l.config.String()
}

func (l *Listener) AddrList() (addrList []net.Addr) {
	// Keep the TCP and UDP addresses for each port together.
	for i := 0; i < len(l.listeners) || i < len(l.udpListeners); i++ {
		if i < len(l.listeners) {
			addrList = append(addrList, l.listeners[i].Addr())
		}
		if i < len(l.udpListeners) {
			addrList = append(addrList, l.udpListeners[i].LocalAddr())
		}
	}
	return
}

var _ C.MultiAddrListener = (*Listener)(nil)
