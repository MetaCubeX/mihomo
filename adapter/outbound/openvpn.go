package outbound

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/metacubex/mihomo/common/contextutils"
	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/dns"
	"github.com/metacubex/mihomo/log"
	ovpn "github.com/metacubex/mihomo/transport/openvpn"

	"golang.org/x/sync/semaphore"
)

type OpenVPN struct {
	*Base
	option *OpenVPNOption
	config *ovpn.ClientConfig

	tunDevice ipStack
	client    *ovpn.Client
	resolver  resolver.Resolver
	dns       []dns.NameServer

	runCtx    context.Context
	runCancel context.CancelFunc
	runLock   *semaphore.Weighted
	running   bool
}

type OpenVPNOption struct {
	BasicOption
	Name               string            `proxy:"name"`
	Server             string            `proxy:"server"`
	Port               int               `proxy:"port"`
	Proto              string            `proxy:"proto,omitempty"`
	Dev                string            `proxy:"dev,omitempty"`
	Cipher             string            `proxy:"cipher,omitempty"`
	DataCiphers        []string          `proxy:"data-ciphers,omitempty"`
	DataCipherFallback string            `proxy:"data-ciphers-fallback,omitempty"`
	Auth               string            `proxy:"auth,omitempty"`
	CompLZO            string            `proxy:"comp-lzo,omitempty"`
	CA                 string            `proxy:"ca"`
	Cert               string            `proxy:"cert,omitempty"`
	Key                string            `proxy:"key,omitempty"`
	TLSAuth            string            `proxy:"tls-auth,omitempty"`
	KeyDirection       string            `proxy:"key-direction,omitempty"`
	TLSCrypt           string            `proxy:"tls-crypt,omitempty"`
	TLSCryptV2         string            `proxy:"tls-crypt-v2,omitempty"`
	Username           string            `proxy:"username,omitempty"`
	Password           string            `proxy:"password,omitempty"`
	PeerInfo           map[string]string `proxy:"peer-info,omitempty"`
	Ping               int               `proxy:"ping,omitempty"`
	PingRestart        int               `proxy:"ping-restart,omitempty"`
	TranWindow         *int              `proxy:"tran-window,omitempty"`
	HandshakeTimeout   int               `proxy:"handshake-timeout,omitempty"`
	MTU                int               `proxy:"mtu,omitempty"`
	UDP                bool              `proxy:"udp,omitempty"`

	IPStack IPStackOption `proxy:"ip-stack,omitempty"`

	RemoteDnsResolve bool     `proxy:"remote-dns-resolve,omitempty"`
	Dns              []string `proxy:"dns,omitempty"`
}

func openVPNTransitionWindow(value *int) (time.Duration, bool, error) {
	if value == nil {
		return 0, false, nil
	}
	if *value < 0 {
		return 0, false, errors.New("openvpn tran-window must be non-negative")
	}
	if int64(*value) > int64((time.Duration(1<<63-1))/time.Second) {
		return 0, false, errors.New("openvpn tran-window is too large")
	}
	return time.Duration(*value) * time.Second, true, nil
}

func NewOpenVPN(option OpenVPNOption) (*OpenVPN, error) {
	if option.HandshakeTimeout < 0 {
		return nil, errors.New("openvpn handshake timeout must be non-negative")
	}
	transitionWindow, transitionWindowSet, err := openVPNTransitionWindow(option.TranWindow)
	if err != nil {
		return nil, err
	}
	option.IPStack.normalize()
	if err := option.IPStack.validate(); err != nil {
		return nil, err
	}
	cfg := &ovpn.ClientConfig{
		RemoteHost:          option.Server,
		RemotePort:          uint16(option.Port),
		Proto:               option.Proto,
		Dev:                 option.Dev,
		Cipher:              option.Cipher,
		DataCiphers:         option.DataCiphers,
		FallbackCipher:      option.DataCipherFallback,
		Auth:                option.Auth,
		CompLZO:             option.CompLZO,
		CA:                  []byte(option.CA),
		Cert:                []byte(option.Cert),
		Key:                 []byte(option.Key),
		TLSAuth:             []byte(option.TLSAuth),
		KeyDirection:        option.KeyDirection,
		TLSCrypt:            []byte(option.TLSCrypt),
		TLSCryptV2:          []byte(option.TLSCryptV2),
		Username:            option.Username,
		Password:            option.Password,
		PeerInfo:            option.PeerInfo,
		PingInterval:        time.Duration(option.Ping) * time.Second,
		PingRestart:         time.Duration(option.PingRestart) * time.Second,
		TransitionWindow:    transitionWindow,
		TransitionWindowSet: transitionWindowSet,
	}
	if err := cfg.Prepare(); err != nil {
		return nil, err
	}

	outbound := &OpenVPN{
		Base: NewBase(BaseOption{
			Name:         option.Name,
			Addr:         cfg.RemoteAddress(),
			Type:         C.OpenVPN,
			ProviderName: option.ProviderName,
			UDP:          true,
			TFO:          option.TFO,
			MPTCP:        option.MPTCP,
			Interface:    option.Interface,
			RoutingMark:  option.RoutingMark,
			Prefer:       option.IPVersion,
		}),
		option:  &option,
		config:  cfg,
		runLock: semaphore.NewWeighted(1),
	}
	if option.RemoteDnsResolve && len(option.Dns) > 0 {
		nss, err := dns.ParseNameServer(option.Dns)
		if err != nil {
			return nil, err
		}
		outbound.dns = nss
	}
	outbound.dialer = option.NewDialer(outbound.DialOptions())
	outbound.runCtx, outbound.runCancel = context.WithCancel(context.Background())
	return outbound, nil
}

func (o *OpenVPN) DialContext(ctx context.Context, metadata *C.Metadata) (_ C.Conn, err error) {
	tunDevice, r, err := o.run(ctx)
	if err != nil {
		return nil, err
	}
	var conn net.Conn
	if !metadata.Resolved() || r != nil {
		if r == nil {
			r = resolver.DefaultResolver
		}
		options := o.DialOptions()
		options = append(options, dialer.WithResolver(r))
		options = append(options, dialer.WithNetDialer(ipStackNetDialer{stack: tunDevice}))
		conn, err = dialer.NewDialer(options...).DialContext(ctx, "tcp", metadata.RemoteAddress())
	} else {
		conn, err = tunDevice.DialTCP(ctx, "tcp", netip.AddrPort{}, metadata.AddrPort())
	}
	if err != nil {
		return nil, err
	}
	if conn == nil {
		return nil, errors.New("conn is nil")
	}
	return NewConn(conn, o), nil
}

func (o *OpenVPN) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (_ C.PacketConn, err error) {
	var pc net.PacketConn
	tunDevice, r, err := o.run(ctx)
	if err != nil {
		return nil, err
	}
	if err = o.resolveUDP(ctx, metadata, r); err != nil {
		return nil, err
	}
	// The ipStack contract guarantees that a generic UDP wildcard supports both address families.
	pc, err = tunDevice.ListenUDP(ctx, "udp", netip.AddrPort{})
	if err != nil {
		return nil, err
	}
	if pc == nil {
		return nil, errors.New("packetConn is nil")
	}
	return NewPacketConn(pc, o), nil
}

func (o *OpenVPN) ResolveUDP(ctx context.Context, metadata *C.Metadata) error {
	_, r, err := o.run(ctx)
	if err != nil {
		return err
	}
	return o.resolveUDP(ctx, metadata, r)
}

func (o *OpenVPN) resolveUDP(ctx context.Context, metadata *C.Metadata, r resolver.Resolver) error {
	if (!metadata.Resolved() || r != nil) && metadata.Host != "" {
		if r == nil {
			r = resolver.DefaultResolver
		}
		ip, err := resolveIPWithResolver(ctx, metadata.Host, o.prefer, r)
		if err != nil {
			return fmt.Errorf("can't resolve ip: %w", err)
		}
		metadata.DstIP = ip
	}
	return nil
}

func (o *OpenVPN) ProxyInfo() C.ProxyInfo {
	info := o.Base.ProxyInfo()
	info.DialerProxy = o.option.DialerProxy
	return info
}

func (o *OpenVPN) IsL3Protocol(metadata *C.Metadata) bool {
	return true
}

func (o *OpenVPN) Close() error {
	if o.runCancel != nil {
		o.runCancel()
	}
	_ = o.runLock.Acquire(context.Background(), 1)
	client := o.client
	tunDevice := o.tunDevice
	o.client = nil
	o.tunDevice = nil
	o.running = false
	o.runLock.Release(1)

	if client != nil {
		_ = client.Close()
	}
	if tunDevice != nil {
		return tunDevice.Close()
	}
	return nil
}

func (o *OpenVPN) run(ctx context.Context) (ipStack, resolver.Resolver, error) {
	runCtx, cancel := context.WithCancel(ctx)
	stop := contextutils.AfterFunc(o.runCtx, cancel)
	defer func() {
		stop()
		cancel()
	}()

	if err := o.runLock.Acquire(runCtx, 1); err != nil {
		return nil, nil, err
	}
	releaseRunLock := true
	defer func() {
		if releaseRunLock {
			o.runLock.Release(1)
		}
	}()

	if o.running {
		if o.tunDevice == nil {
			return nil, nil, net.ErrClosed
		}
		if o.config.PingRestart > 0 && o.client != nil {
			if sinceReceive := o.client.SinceReceive(); sinceReceive >= o.config.PingRestart {
				log.Warnln(
					"[OpenVPN](%s) session stale on dial (%s since last receive), resetting tunnel",
					o.name,
					sinceReceive.Round(time.Second),
				)
				o.resetRunningLocked()
			} else {
				return o.tunDevice, o.resolver, nil
			}
		} else {
			return o.tunDevice, o.resolver, nil
		}
	}
	if o.runCtx.Err() != nil {
		return nil, nil, o.runCtx.Err()
	}

	if o.option.HandshakeTimeout > 0 {
		type runResult struct {
			tunDevice ipStack
			resolver  resolver.Resolver
			err       error
		}

		releaseRunLock = false
		resultCh := make(chan runResult, 1)
		go func() {
			defer o.runLock.Release(1)

			handshakeTimeout := time.Duration(o.option.HandshakeTimeout) * time.Second
			handshakeCtx, handshakeCancel := context.WithTimeout(o.runCtx, handshakeTimeout)
			defer handshakeCancel()

			tunDevice, r, err := o.startLocked(handshakeCtx)
			resultCh <- runResult{tunDevice: tunDevice, resolver: r, err: err}
		}()

		select {
		case result := <-resultCh:
			return result.tunDevice, result.resolver, result.err
		case <-runCtx.Done():
			return nil, nil, runCtx.Err()
		}
	}

	return o.startLocked(runCtx)
}

func (o *OpenVPN) startLocked(handshakeCtx context.Context) (ipStack, resolver.Resolver, error) {
	packetIO, err := o.openPacketIO(handshakeCtx)
	if err != nil {
		return nil, nil, fmt.Errorf("connect OpenVPN server: %w", err)
	}
	client, err := ovpn.NewClient(o.config, packetIO)
	if err != nil {
		_ = packetIO.Close()
		return nil, nil, err
	}
	push, err := client.Handshake(handshakeCtx)
	if err != nil {
		_ = client.Close()
		return nil, nil, fmt.Errorf("make OpenVPN handshake: %w", err)
	}
	log.Debugln("[OpenVPN](%s) handshake complete: prefixes=%v routes=%v peer-id=%d dns=%v redirect=%t block-ipv6=%t", o.name, push.Prefixes, push.Routes, push.PeerID, push.DNS, push.Redirect, push.BlockIPv6)

	mtu := o.option.MTU
	if mtu == 0 {
		mtu = 1500
	}
	tunDevice, err := newIPStack(o.option.IPStack, push.Prefixes, uint32(mtu))
	if err != nil {
		_ = client.Close()
		return nil, nil, fmt.Errorf("create OpenVPN stack device: %w", err)
	}
	if err := tunDevice.Start(); err != nil {
		_ = client.Close()
		_ = tunDevice.Close()
		return nil, nil, err
	}
	o.client = client
	o.tunDevice = tunDevice
	o.running = true
	if o.option.RemoteDnsResolve && len(o.dns) > 0 && o.resolver == nil {
		nss := append([]dns.NameServer(nil), o.dns...)
		for i := range nss {
			nss[i].ProxyAdapter = o
		}
		o.resolver = dns.NewResolver(dns.Config{
			Main: nss,
			IPv6: openVPNPrefixesHas6(push.Prefixes),
		})
	}
	o.startPacketLoops()
	return o.tunDevice, o.resolver, nil
}

func openVPNPrefixesHas6(prefixes []netip.Prefix) bool {
	for _, prefix := range prefixes {
		if !prefix.Addr().Unmap().Is4() {
			return true
		}
	}
	return false
}

func (o *OpenVPN) openPacketIO(ctx context.Context) (ovpn.PacketIO, error) {
	switch o.config.Proto {
	case ovpn.ProtoUDP:
		conn, err := o.dialer.DialContext(ctx, "udp", o.addr)
		if err != nil {
			return nil, err
		}
		return ovpn.NewDatagramPacketIO(conn), nil
	case ovpn.ProtoTCP:
		conn, err := o.dialer.DialContext(ctx, "tcp", o.addr)
		if err != nil {
			return nil, err
		}
		return ovpn.NewTCPPacketIO(conn), nil
	default:
		return nil, fmt.Errorf("unsupported openvpn proto %q", o.config.Proto)
	}
}

func (o *OpenVPN) resetRunningLocked() {
	client := o.client
	tunDevice := o.tunDevice
	r := o.resolver
	o.client = nil
	o.tunDevice = nil
	o.running = false

	if r != nil {
		r.ResetConnection()
	}
	if client != nil {
		_ = client.Close()
	}
	if tunDevice != nil {
		_ = tunDevice.Close()
	}
}

func (o *OpenVPN) startPacketLoops() {
	runCtx, runCancel := context.WithCancel(o.runCtx)
	client := o.client
	tunDevice := o.tunDevice
	r := o.resolver
	var stopOnce sync.Once
	stop := func() {
		stopOnce.Do(func() {
			runCancel()
			if r != nil {
				r.ResetConnection()
			}
			_ = client.Close()
			_ = tunDevice.Close()
			_ = o.runLock.Acquire(context.Background(), 1)
			if o.client == client {
				o.client = nil
				o.tunDevice = nil
				o.running = false
			}
			o.runLock.Release(1)
		})
	}
	go func() {
		defer stop()
		buf := make([]byte, 64*1024)
		bufs := [][]byte{buf}
		sizes := []int{0}
		for runCtx.Err() == nil {
			_, err := tunDevice.Read(bufs, sizes, 0)
			if err != nil {
				if runCtx.Err() == nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, os.ErrClosed) {
					log.Errorln("[OpenVPN](%s) error reading from stack device: %v", o.name, err)
				}
				return
			}
			if err := client.WriteIPPacket(runCtx, buf[:sizes[0]]); err != nil {
				if !errors.Is(err, context.Canceled) && !errors.Is(err, net.ErrClosed) {
					log.Warnln("[OpenVPN](%s) error writing packet to OpenVPN link: %v", o.name, err)
				}
				return
			}
		}
	}()

	go func() {
		defer stop()
		for runCtx.Err() == nil {
			packet, err := client.ReadIPPacket(runCtx)
			if err != nil {
				if runCtx.Err() == nil && (errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrClosed)) {
					log.Warnln("[OpenVPN](%s) OpenVPN link closed while reading packet: %v", o.name, err)
				} else if !errors.Is(err, context.Canceled) && !errors.Is(err, net.ErrClosed) && !errors.Is(err, os.ErrClosed) {
					log.Warnln("[OpenVPN](%s) error reading packet from OpenVPN link: %v", o.name, err)
				}
				return
			}
			if _, err := tunDevice.Write([][]byte{packet}, 0); err != nil {
				if !errors.Is(err, net.ErrClosed) {
					log.Errorln("[OpenVPN](%s) error writing to stack device: %v", o.name, err)
				}
				return
			}
		}
	}()

	if o.config.PingInterval > 0 {
		go func() {
			defer stop()
			runOpenVPNPingLoop(runCtx, o.config.PingInterval, client.SinceSend, func(ctx context.Context, sinceSend time.Duration) error {
				if err := client.WritePing(ctx); err != nil {
					if !errors.Is(err, context.Canceled) && !errors.Is(err, net.ErrClosed) {
						log.Warnln("[OpenVPN](%s) error writing ping packet: %v", o.name, err)
					}
					return err
				}
				log.Debugln("[OpenVPN](%s) sent ping packet after %s idle", o.name, sinceSend.Round(time.Second))
				return nil
			})
		}()
	}

	if o.config.PingRestart > 0 {
		go func() {
			defer stop()
			runOpenVPNPingRestartLoop(runCtx, o.config.PingRestart, client.SinceReceive, func(sinceReceive time.Duration) {
				log.Warnln(
					"[OpenVPN](%s) ping-restart timeout: no packet received for %s",
					o.name,
					sinceReceive.Round(time.Second),
				)
			})
		}()
	}
}

func openVPNTimerRemaining(interval, elapsed time.Duration) time.Duration {
	if elapsed < 0 {
		return interval
	}
	remaining := interval - elapsed
	if remaining <= 0 {
		return 0
	}
	return remaining
}

// openVPNMaxTimerStep bounds each sleep of the ping/ping-restart timers so
// wall-clock jumps across OS sleep (when Go's monotonic timer freezes on
// platforms such as macOS) are observed promptly after wake even before a new
// dial occurs.
const openVPNMaxTimerStep = 5 * time.Second

func openVPNTimerStep(remaining, maxStep time.Duration) time.Duration {
	if maxStep > 0 && remaining > maxStep {
		return maxStep
	}
	return remaining
}

func openVPNElapsedSince(last, now time.Time) time.Duration {
	elapsed := now.Sub(last)
	if wall := now.Round(0).Sub(last.Round(0)); wall > elapsed {
		elapsed = wall
	}
	if elapsed < 0 {
		return 0
	}
	return elapsed
}

func runOpenVPNPingLoop(
	ctx context.Context,
	interval time.Duration,
	sinceSend func() time.Duration,
	sendPing func(ctx context.Context, elapsed time.Duration) error,
) {
	runOpenVPNPingLoopWithCap(ctx, interval, openVPNMaxTimerStep, sinceSend, sendPing)
}

func runOpenVPNPingLoopWithCap(
	ctx context.Context,
	interval time.Duration,
	maxStep time.Duration,
	sinceSend func() time.Duration,
	sendPing func(ctx context.Context, elapsed time.Duration) error,
) {
	var lastAttempt time.Time
	nextWait := func() (time.Duration, time.Duration) {
		elapsed := sinceSend()
		remaining := openVPNTimerRemaining(interval, elapsed)
		if !lastAttempt.IsZero() {
			// Guard against spinning when a recoverable dropped UDP datagram
			// leaves lastSend unchanged, while still honoring wall-clock jumps
			// across OS sleep.
			if attemptRemaining := openVPNTimerRemaining(interval, openVPNElapsedSince(lastAttempt, time.Now())); attemptRemaining > remaining {
				remaining = attemptRemaining
			}
		}
		return remaining, elapsed
	}

	wait, elapsed := nextWait()
	if wait == 0 {
		if sendPing(ctx, elapsed) != nil {
			return
		}
		lastAttempt = time.Now()
		wait = interval
	}
	timer := time.NewTimer(openVPNTimerStep(wait, maxStep))
	defer timer.Stop()
	for {
		select {
		case <-timer.C:
			remaining, elapsed := nextWait()
			if remaining > 0 {
				timer.Reset(openVPNTimerStep(remaining, maxStep))
				continue
			}
			if sendPing(ctx, elapsed) != nil {
				return
			}
			lastAttempt = time.Now()
			timer.Reset(openVPNTimerStep(interval, maxStep))
		case <-ctx.Done():
			return
		}
	}
}

func runOpenVPNPingRestartLoop(
	ctx context.Context,
	interval time.Duration,
	sinceReceive func() time.Duration,
	onTimeout func(elapsed time.Duration),
) {
	runOpenVPNPingRestartLoopWithCap(ctx, interval, openVPNMaxTimerStep, sinceReceive, onTimeout)
}

func runOpenVPNPingRestartLoopWithCap(
	ctx context.Context,
	interval time.Duration,
	maxStep time.Duration,
	sinceReceive func() time.Duration,
	onTimeout func(elapsed time.Duration),
) {
	wait := openVPNTimerRemaining(interval, sinceReceive())
	if wait == 0 {
		onTimeout(sinceReceive())
		return
	}
	timer := time.NewTimer(openVPNTimerStep(wait, maxStep))
	defer timer.Stop()
	for {
		select {
		case <-timer.C:
			elapsed := sinceReceive()
			remaining := openVPNTimerRemaining(interval, elapsed)
			if remaining == 0 {
				onTimeout(elapsed)
				return
			}
			timer.Reset(openVPNTimerStep(remaining, maxStep))
		case <-ctx.Done():
			return
		}
	}
}
