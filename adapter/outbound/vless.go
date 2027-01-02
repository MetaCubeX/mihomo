package outbound

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/metacubex/mihomo/common/convert"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/ca"
	"github.com/metacubex/mihomo/component/ech"
	tlsC "github.com/metacubex/mihomo/component/tls"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/gun"
	"github.com/metacubex/mihomo/transport/jls"
	"github.com/metacubex/mihomo/transport/muxcool"
	"github.com/metacubex/mihomo/transport/restls"
	"github.com/metacubex/mihomo/transport/shadowtls"
	"github.com/metacubex/mihomo/transport/tuic/common"
	"github.com/metacubex/mihomo/transport/vless"
	"github.com/metacubex/mihomo/transport/vless/encryption"
	"github.com/metacubex/mihomo/transport/vmess"
	"github.com/metacubex/mihomo/transport/xhttp"

	"github.com/metacubex/http"
	"github.com/metacubex/quic-go"
	vmessSing "github.com/metacubex/sing-vmess"
	"github.com/metacubex/sing-vmess/packetaddr"
	M "github.com/metacubex/sing/common/metadata"
	"github.com/metacubex/tls"
	"github.com/samber/lo"
)

type Vless struct {
	*Base
	client *vless.Client
	option *VlessOption

	encryption *encryption.ClientInstance

	// for gun mux
	gunClient *gun.Client
	// for xhttp
	xhttpClient *xhttp.Client
	// for Mux.Cool
	muxCoolClient *muxcool.Client

	echConfig       *ech.Config
	shadowTLSConfig *shadowtls.Config
	restlsConfig    *restls.Config
	jlsConfig       *jls.Config
	realityConfig   *tlsC.RealityConfig
}

type VlessOption struct {
	BasicOption
	Name              string            `proxy:"name"`
	Server            string            `proxy:"server"`
	Port              int               `proxy:"port"`
	UUID              string            `proxy:"uuid"`
	Flow              string            `proxy:"flow,omitempty"`
	TLS               bool              `proxy:"tls,omitempty"`
	ALPN              []string          `proxy:"alpn,omitempty"`
	UDP               bool              `proxy:"udp,omitempty"`
	PacketAddr        bool              `proxy:"packet-addr,omitempty"`
	XUDP              bool              `proxy:"xudp,omitempty"`
	PacketEncoding    string            `proxy:"packet-encoding,omitempty"`
	Encryption        string            `proxy:"encryption,omitempty"`
	Network           string            `proxy:"network,omitempty"`
	ECHOpts           ECHOptions        `proxy:"ech-opts,omitempty"`
	ShadowTLSOpts     ShadowTLSOptions  `proxy:"shadow-tls-opts,omitempty"`
	RestlsOpts        RestlsOptions     `proxy:"restls-opts,omitempty"`
	JLSOpts           JLSOptions        `proxy:"jls-opts,omitempty"`
	RealityOpts       RealityOptions    `proxy:"reality-opts,omitempty"`
	HTTPOpts          HTTPOptions       `proxy:"http-opts,omitempty"`
	HTTP2Opts         HTTP2Options      `proxy:"h2-opts,omitempty"`
	GrpcOpts          GrpcOptions       `proxy:"grpc-opts,omitempty"`
	WSOpts            WSOptions         `proxy:"ws-opts,omitempty"`
	XHTTPOpts         XHTTPOptions      `proxy:"xhttp-opts,omitempty"`
	WSHeaders         map[string]string `proxy:"ws-headers,omitempty"`
	SkipCertVerify    bool              `proxy:"skip-cert-verify,omitempty"`
	NameCertVerify    string            `proxy:"name-cert-verify,omitempty"`
	Fingerprint       string            `proxy:"fingerprint,omitempty"`
	Certificate       string            `proxy:"certificate,omitempty"`
	PrivateKey        string            `proxy:"private-key,omitempty"`
	ServerName        string            `proxy:"servername,omitempty"`
	ClientFingerprint string            `proxy:"client-fingerprint,omitempty"`
	MuxCoolOpts       MuxCoolOptions    `proxy:"mux-cool,omitempty"`
}

type XHTTPOptions struct {
	Path                        string                 `proxy:"path,omitempty"`
	Host                        string                 `proxy:"host,omitempty"`
	Mode                        string                 `proxy:"mode,omitempty"`
	Headers                     map[string]string      `proxy:"headers,omitempty"`
	NoGRPCHeader                bool                   `proxy:"no-grpc-header,omitempty"`
	XPaddingBytes               string                 `proxy:"x-padding-bytes,omitempty"`
	XPaddingObfsMode            bool                   `proxy:"x-padding-obfs-mode,omitempty"`
	XPaddingKey                 string                 `proxy:"x-padding-key,omitempty"`
	XPaddingHeader              string                 `proxy:"x-padding-header,omitempty"`
	XPaddingPlacement           string                 `proxy:"x-padding-placement,omitempty"`
	XPaddingMethod              string                 `proxy:"x-padding-method,omitempty"`
	UplinkHTTPMethod            string                 `proxy:"uplink-http-method,omitempty"`
	SessionPlacement            string                 `proxy:"session-placement,omitempty"`
	SessionKey                  string                 `proxy:"session-key,omitempty"`
	SessionTable                string                 `proxy:"session-table,omitempty"`
	SessionLength               string                 `proxy:"session-length,omitempty"`
	SeqPlacement                string                 `proxy:"seq-placement,omitempty"`
	SeqKey                      string                 `proxy:"seq-key,omitempty"`
	UplinkDataPlacement         string                 `proxy:"uplink-data-placement,omitempty"`
	UplinkDataKey               string                 `proxy:"uplink-data-key,omitempty"`
	UplinkChunkSize             string                 `proxy:"uplink-chunk-size,omitempty"`
	ScMaxEachPostBytes          string                 `proxy:"sc-max-each-post-bytes,omitempty"`
	ScMinPostsIntervalMs        string                 `proxy:"sc-min-posts-interval-ms,omitempty"`
	MaxReceiveBufferPerStream   int                    `proxy:"max-receive-buffer-per-stream,omitempty"`
	ReuseSettings               *XHTTPReuseSettings    `proxy:"reuse-settings,omitempty"` // aka XMUX
	DownloadSettings            *XHTTPDownloadSettings `proxy:"download-settings,omitempty"`
}

type XHTTPReuseSettings struct {
	MaxConcurrency   string `proxy:"max-concurrency,omitempty"`
	MaxConnections   string `proxy:"max-connections,omitempty"`
	CMaxReuseTimes   string `proxy:"c-max-reuse-times,omitempty"`
	HMaxRequestTimes string `proxy:"h-max-request-times,omitempty"`
	HMaxReusableSecs string `proxy:"h-max-reusable-secs,omitempty"`
	HKeepAlivePeriod int    `proxy:"h-keep-alive-period,omitempty"`
}

type XHTTPDownloadSettings struct {
	// xhttp part
	Path                      *string             `proxy:"path,omitempty"`
	Host                      *string             `proxy:"host,omitempty"`
	Headers                   *map[string]string  `proxy:"headers,omitempty"`
	ReuseSettings             *XHTTPReuseSettings `proxy:"reuse-settings,omitempty"` // aka XMUX
	MaxReceiveBufferPerStream *int                `proxy:"max-receive-buffer-per-stream,omitempty"`
	// proxy part
	Server            *string           `proxy:"server,omitempty"`
	Port              *int              `proxy:"port,omitempty"`
	TLS               *bool             `proxy:"tls,omitempty"`
	ALPN              *[]string         `proxy:"alpn,omitempty"`
	ECHOpts           *ECHOptions       `proxy:"ech-opts,omitempty"`
	ShadowTLSOpts     *ShadowTLSOptions `proxy:"shadow-tls-opts,omitempty"`
	RestlsOpts        *RestlsOptions    `proxy:"restls-opts,omitempty"`
	JLSOpts           *JLSOptions       `proxy:"jls-opts,omitempty"`
	RealityOpts       *RealityOptions   `proxy:"reality-opts,omitempty"`
	SkipCertVerify    *bool             `proxy:"skip-cert-verify,omitempty"`
	NameCertVerify    *string           `proxy:"name-cert-verify,omitempty"`
	Fingerprint       *string           `proxy:"fingerprint,omitempty"`
	Certificate       *string           `proxy:"certificate,omitempty"`
	PrivateKey        *string           `proxy:"private-key,omitempty"`
	ServerName        *string           `proxy:"servername,omitempty"`
	ClientFingerprint *string           `proxy:"client-fingerprint,omitempty"`
}

func (v *Vless) StreamConnContext(ctx context.Context, c net.Conn, metadata *C.Metadata) (_ net.Conn, err error) {
	c, err = v.streamTransportContext(ctx, c)
	if err != nil {
		return nil, err
	}
	return v.streamConnContext(ctx, c, metadata)
}

// streamTransportContext setup the transport layer (tls, ws, http, h2...) on c
func (v *Vless) streamTransportContext(ctx context.Context, c net.Conn) (_ net.Conn, err error) {
	switch v.option.Network {
	case "ws":
		host, port, _ := net.SplitHostPort(v.addr)
		wsOpts := &vmess.WebsocketConfig{
			Host:                     host,
			Port:                     port,
			Path:                     v.option.WSOpts.Path,
			MaxEarlyData:             v.option.WSOpts.MaxEarlyData,
			EarlyDataHeaderName:      v.option.WSOpts.EarlyDataHeaderName,
			V2rayHttpUpgrade:         v.option.WSOpts.V2rayHttpUpgrade,
			V2rayHttpUpgradeFastOpen: v.option.WSOpts.V2rayHttpUpgradeFastOpen,
			ClientFingerprint:        v.option.ClientFingerprint,
			ECHConfig:                v.echConfig,
			Headers:                  http.Header{},
		}

		if len(v.option.WSOpts.Headers) != 0 {
			for key, value := range v.option.WSOpts.Headers {
				wsOpts.Headers.Add(key, value)
			}
		}
		if v.option.TLS {
			serverName := host
			if v.option.ServerName != "" {
				serverName = v.option.ServerName
			} else if host := wsOpts.Headers.Get("Host"); host != "" {
				serverName = host
			}

			if v.shadowTLSConfig != nil || v.restlsConfig != nil || v.jlsConfig != nil {
				c, err = vmess.StreamTLSConn(ctx, c, &vmess.TLSConfig{
					Host:              serverName,
					SkipCertVerify:    v.option.SkipCertVerify,
					NameCertVerify:    v.option.NameCertVerify,
					FingerPrint:       v.option.Fingerprint,
					Certificate:       v.option.Certificate,
					PrivateKey:        v.option.PrivateKey,
					ClientFingerprint: v.option.ClientFingerprint,
					NextProtos:        []string{"http/1.1"},
					ShadowTLS:         v.shadowTLSConfig,
					Restls:            v.restlsConfig,
					JLS:               v.jlsConfig,
				})
				if err != nil {
					return nil, err
				}
			} else {
				wsOpts.TLS = true
				wsOpts.TLSConfig, err = ca.GetTLSConfig(ca.Option{
					TLSConfig: &tls.Config{
						ServerName:         serverName,
						InsecureSkipVerify: v.option.SkipCertVerify,
						NextProtos:         []string{"http/1.1"},
					},
					Fingerprint:    v.option.Fingerprint,
					NameCertVerify: v.option.NameCertVerify,
					Certificate:    v.option.Certificate,
					PrivateKey:     v.option.PrivateKey,
				})
				if err != nil {
					return nil, err
				}
			}
		} else {
			if host := wsOpts.Headers.Get("Host"); host == "" {
				wsOpts.Headers.Set("Host", convert.RandHost())
				convert.SetUserAgent(wsOpts.Headers)
			}
		}
		c, err = vmess.StreamWebsocketConn(ctx, c, wsOpts)
	case "http":
		// readability first, so just copy default TLS logic
		c, err = v.streamTLSConn(ctx, c, false)
		if err != nil {
			return nil, err
		}

		host, _, _ := net.SplitHostPort(v.addr)
		httpOpts := &vmess.HTTPConfig{
			Host:    host,
			Method:  v.option.HTTPOpts.Method,
			Path:    v.option.HTTPOpts.Path,
			Headers: v.option.HTTPOpts.Headers,
		}

		c = vmess.StreamHTTPConn(c, httpOpts)
	case "h2":
		c, err = v.streamTLSConn(ctx, c, true)
		if err != nil {
			return nil, err
		}

		h2Opts := &vmess.H2Config{
			Hosts: v.option.HTTP2Opts.Host,
			Path:  v.option.HTTP2Opts.Path,
		}

		c, err = vmess.StreamH2Conn(ctx, c, h2Opts)
	case "grpc":
		break // already handle in dialContext
	case "xhttp":
		break // already handle in dialContext
	default:
		// default tcp network
		// handle TLS
		c, err = v.streamTLSConn(ctx, c, false)
	}

	if err != nil {
		return nil, err
	}
	return c, nil
}

// dialMuxCool opens a new connection to the server carrying Mux.Cool frames
func (v *Vless) dialMuxCool(ctx context.Context) (_ net.Conn, err error) {
	c, err := v.dialContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("%s connect error: %s", v.addr, err.Error())
	}
	defer func(c net.Conn) {
		safeConnClose(c, err)
	}(c)

	c, err = v.streamTransportContext(ctx, c)
	if err != nil {
		return nil, fmt.Errorf("%s connect error: %s", v.addr, err.Error())
	}
	if ctx.Done() != nil {
		done := N.SetupContextForConn(ctx, c)
		defer done(&err)
	}
	if v.encryption != nil {
		c, err = v.encryption.Handshake(c)
		if err != nil {
			return nil, fmt.Errorf("%s connect error: %s", v.addr, err.Error())
		}
	}
	return v.client.StreamConn(c, &vless.DstAddr{Mux: true})
}

func (v *Vless) streamConnContext(ctx context.Context, c net.Conn, metadata *C.Metadata) (conn net.Conn, err error) {
	if ctx.Done() != nil {
		done := N.SetupContextForConn(ctx, c)
		defer done(&err)
	}
	if v.encryption != nil {
		c, err = v.encryption.Handshake(c)
		if err != nil {
			return
		}
	}
	if metadata.NetWork == C.UDP {
		if v.option.PacketAddr {
			metadata = &C.Metadata{
				NetWork: C.UDP,
				Host:    packetaddr.SeqPacketMagicAddress,
				DstPort: 443,
			}
		} else {
			metadata = &C.Metadata{ // a clear metadata only contains ip
				NetWork: C.UDP,
				DstIP:   metadata.DstIP,
				DstPort: metadata.DstPort,
			}
		}
		conn, err = v.client.StreamConn(c, parseVlessAddr(metadata, v.option.XUDP))
	} else {
		conn, err = v.client.StreamConn(c, parseVlessAddr(metadata, false))
	}
	if err != nil {
		conn = nil
	}
	return
}

func (v *Vless) streamTLSConn(ctx context.Context, conn net.Conn, isH2 bool) (net.Conn, error) {
	if v.option.TLS {
		host, _, _ := net.SplitHostPort(v.addr)

		tlsOpts := vmess.TLSConfig{
			Host:              host,
			SkipCertVerify:    v.option.SkipCertVerify,
			NameCertVerify:    v.option.NameCertVerify,
			FingerPrint:       v.option.Fingerprint,
			Certificate:       v.option.Certificate,
			PrivateKey:        v.option.PrivateKey,
			ClientFingerprint: v.option.ClientFingerprint,
			ECH:               v.echConfig,
			ShadowTLS:         v.shadowTLSConfig,
			Restls:            v.restlsConfig,
			JLS:               v.jlsConfig,
			Reality:           v.realityConfig,
			NextProtos:        v.option.ALPN,
		}

		if isH2 {
			tlsOpts.NextProtos = []string{"h2"}
		}

		if v.option.ServerName != "" {
			tlsOpts.Host = v.option.ServerName
		}

		return vmess.StreamTLSConn(ctx, conn, &tlsOpts)
	}

	return conn, nil
}

func (v *Vless) dialContext(ctx context.Context) (c net.Conn, err error) {
	switch v.option.Network {
	case "grpc": // gun transport
		return v.gunClient.Dial()
	case "xhttp":
		return v.xhttpClient.Dial(ctx)
	default:
	}
	return v.dialer.DialContext(ctx, "tcp", v.addr)
}

// DialContext implements C.ProxyAdapter
func (v *Vless) DialContext(ctx context.Context, metadata *C.Metadata) (_ C.Conn, err error) {
	if v.muxCoolClient != nil {
		c, err := v.muxCoolClient.DialContext(ctx, M.ParseSocksaddrHostPort(metadata.String(), metadata.DstPort))
		if err != nil {
			return nil, err
		}
		return NewConn(c, v), nil
	}
	c, err := v.dialContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("%s connect error: %s", v.addr, err.Error())
	}
	defer func(c net.Conn) {
		safeConnClose(c, err)
	}(c)

	c, err = v.StreamConnContext(ctx, c, metadata)
	if err != nil {
		return nil, fmt.Errorf("%s connect error: %s", v.addr, err.Error())
	}
	return NewConn(c, v), err
}

// ListenPacketContext implements C.ProxyAdapter
func (v *Vless) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (_ C.PacketConn, err error) {
	if err = v.ResolveUDP(ctx, metadata); err != nil {
		return nil, err
	}

	c, err := v.dialContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("%s connect error: %s", v.addr, err.Error())
	}
	defer func(c net.Conn) {
		safeConnClose(c, err)
	}(c)

	c, err = v.StreamConnContext(ctx, c, metadata)
	if err != nil {
		return nil, fmt.Errorf("%s connect error: %s", v.addr, err.Error())
	}

	if v.option.XUDP {
		var globalID [8]byte
		if metadata.SourceValid() {
			globalID = utils.GlobalID(metadata.SourceAddress())
		}
		return NewPacketConn(N.NewThreadSafePacketConn(
			vmessSing.NewXUDPConn(c,
				globalID,
				M.SocksaddrFromNet(metadata.UDPAddr())),
		), v), nil
	} else if v.option.PacketAddr {
		return NewPacketConn(N.NewThreadSafePacketConn(
			packetaddr.NewConn(v.client.PacketConn(c, metadata.UDPAddr()),
				M.SocksaddrFromNet(metadata.UDPAddr())),
		), v), nil
	}
	return NewPacketConn(N.NewThreadSafePacketConn(v.client.PacketConn(c, metadata.UDPAddr())), v), nil
}

// SupportUOT implements C.ProxyAdapter
func (v *Vless) SupportUOT() bool {
	return true
}

// ProxyInfo implements C.ProxyAdapter
func (v *Vless) ProxyInfo() C.ProxyInfo {
	info := v.Base.ProxyInfo()
	info.DialerProxy = v.option.DialerProxy
	return info
}

// Close implements C.ProxyAdapter
func (v *Vless) Close() error {
	var errs []error
	if v.muxCoolClient != nil {
		if err := v.muxCoolClient.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if v.gunClient != nil {
		if err := v.gunClient.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if v.xhttpClient != nil {
		if err := v.xhttpClient.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func parseVlessAddr(metadata *C.Metadata, xudp bool) *vless.DstAddr {
	var addrType byte
	var addr []byte
	switch metadata.AddrType() {
	case C.AtypIPv4:
		addrType = vless.AtypIPv4
		addr = make([]byte, net.IPv4len)
		copy(addr[:], metadata.DstIP.AsSlice())
	case C.AtypIPv6:
		addrType = vless.AtypIPv6
		addr = make([]byte, net.IPv6len)
		copy(addr[:], metadata.DstIP.AsSlice())
	case C.AtypDomainName:
		addrType = vless.AtypDomainName
		addr = make([]byte, len(metadata.Host)+1)
		addr[0] = byte(len(metadata.Host))
		copy(addr[1:], metadata.Host)
	}

	return &vless.DstAddr{
		UDP:      metadata.NetWork == C.UDP,
		AddrType: addrType,
		Addr:     addr,
		Port:     metadata.DstPort,
		Mux:      metadata.NetWork == C.UDP && xudp,
	}
}

func NewVless(option VlessOption) (*Vless, error) {
	var addons *vless.Addons
	if len(option.Flow) >= 16 {
		option.Flow = option.Flow[:16]
		if option.Flow != vless.XRV {
			return nil, fmt.Errorf("unsupported xtls flow type: %s", option.Flow)
		}
		addons = &vless.Addons{
			Flow: option.Flow,
		}
	}

	switch option.PacketEncoding {
	case "packetaddr", "packet":
		option.PacketAddr = true
		option.XUDP = false
	default: // https://github.com/XTLS/Xray-core/pull/1567#issuecomment-1407305458
		if !option.PacketAddr {
			option.XUDP = true
		}
	}
	if option.XUDP {
		option.PacketAddr = false
	}

	if option.MuxCoolOpts.Enabled && addons != nil {
		return nil, fmt.Errorf("mux-cool can't be used with flow %s", option.Flow)
	}

	client, err := vless.NewClient(option.UUID, addons)
	if err != nil {
		return nil, err
	}

	v := &Vless{
		Base: NewBase(BaseOption{
			Name:         option.Name,
			Addr:         net.JoinHostPort(option.Server, strconv.Itoa(option.Port)),
			Type:         C.Vless,
			ProviderName: option.ProviderName,
			UDP:          option.UDP,
			XUDP:         option.XUDP,
			TFO:          option.TFO,
			MPTCP:        option.MPTCP,
			Interface:    option.Interface,
			RoutingMark:  option.RoutingMark,
			Prefer:       option.IPVersion,
		}),
		client: client,
		option: &option,
	}
	v.dialer = option.NewDialer(v.DialOptions())
	if option.MuxCoolOpts.Enabled {
		v.muxCoolClient = muxcool.NewClient(v.dialMuxCool, option.MuxCoolOpts.Concurrency)
	}

	v.encryption, err = encryption.NewClient(option.Encryption)
	if err != nil {
		return nil, err
	}

	v.echConfig, err = v.option.ECHOpts.Parse()
	if err != nil {
		return nil, err
	}
	v.shadowTLSConfig, err = option.ShadowTLSOpts.Parse()
	if err != nil {
		return nil, err
	}
	v.restlsConfig, err = option.RestlsOpts.Parse(option.ServerName, option.ClientFingerprint)
	if err != nil {
		return nil, err
	}
	v.jlsConfig, err = option.JLSOpts.Parse()
	if err != nil {
		return nil, err
	}
	v.realityConfig, err = v.option.RealityOpts.Parse()
	if err != nil {
		return nil, err
	}
	securityModes := make([]string, 0, 4)
	if v.shadowTLSConfig != nil {
		securityModes = append(securityModes, "ShadowTLS")
	}
	if v.restlsConfig != nil {
		securityModes = append(securityModes, "Restls")
	}
	if v.jlsConfig != nil {
		securityModes = append(securityModes, "JLS")
	}
	if v.realityConfig != nil {
		securityModes = append(securityModes, "REALITY")
	}
	if len(securityModes) > 1 {
		return nil, errors.New("security modes are mutually exclusive: " + strings.Join(securityModes, ", "))
	}
	securityMode := ""
	if len(securityModes) == 1 {
		securityMode = securityModes[0]
	}
	if securityMode != "" && !option.TLS {
		return nil, fmt.Errorf("%s requires TLS", securityMode)
	}

	switch option.Network {
	case "h2":
		if len(option.HTTP2Opts.Host) == 0 {
			option.HTTP2Opts.Host = append(option.HTTP2Opts.Host, "www.example.com")
		}
	case "grpc":
		dialFn := func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := v.dialer.DialContext(ctx, "tcp", v.addr)
			if err != nil {
				return nil, fmt.Errorf("%s connect error: %s", v.addr, err.Error())
			}
			return c, nil
		}

		gunConfig := &gun.Config{
			ServiceName:  option.GrpcOpts.GrpcServiceName,
			UserAgent:    option.GrpcOpts.GrpcUserAgent,
			Host:         option.ServerName,
			PingInterval: option.GrpcOpts.PingInterval,
		}
		if option.ServerName == "" {
			gunConfig.Host = v.addr
		}
		var tlsConfig *vmess.TLSConfig
		if option.TLS {
			tlsConfig = &vmess.TLSConfig{
				Host:              option.ServerName,
				SkipCertVerify:    option.SkipCertVerify,
				NameCertVerify:    option.NameCertVerify,
				FingerPrint:       option.Fingerprint,
				Certificate:       option.Certificate,
				PrivateKey:        option.PrivateKey,
				ClientFingerprint: option.ClientFingerprint,
				NextProtos:        []string{"h2"},
				ECH:               v.echConfig,
				ShadowTLS:         v.shadowTLSConfig,
				Restls:            v.restlsConfig,
				JLS:               v.jlsConfig,
				Reality:           v.realityConfig,
			}
			if option.ServerName == "" {
				host, _, _ := net.SplitHostPort(v.addr)
				tlsConfig.Host = host
			}
		}

		v.gunClient = gun.NewClient(
			func() *gun.Transport {
				return gun.NewTransport(dialFn, tlsConfig, gunConfig)
			},
			option.GrpcOpts.MaxConnections,
			option.GrpcOpts.MinStreams,
			option.GrpcOpts.MaxStreams,
		)
	case "xhttp":
		requestHost := v.option.XHTTPOpts.Host
		if requestHost == "" {
			if v.option.ServerName != "" {
				requestHost = v.option.ServerName
			} else {
				requestHost = v.option.Server
			}
			if ip, err := netip.ParseAddr(requestHost); err == nil && ip.Is6() {
				requestHost = "[" + requestHost + "]"
			}
		}

		h2ReceiveWindow := option.XHTTPOpts.MaxReceiveBufferPerStream
		if h2ReceiveWindow < 0 || int64(h2ReceiveWindow) > 1<<31-1 {
			return nil, fmt.Errorf("xhttp max-receive-buffer-per-stream must be between 0 and 2147483647 bytes")
		}
		var hKeepAlivePeriod time.Duration

		var reuseCfg *xhttp.ReuseConfig
		if option.XHTTPOpts.ReuseSettings != nil {
			reuseCfg = &xhttp.ReuseConfig{
				MaxConcurrency:   option.XHTTPOpts.ReuseSettings.MaxConcurrency,
				MaxConnections:   option.XHTTPOpts.ReuseSettings.MaxConnections,
				CMaxReuseTimes:   option.XHTTPOpts.ReuseSettings.CMaxReuseTimes,
				HMaxRequestTimes: option.XHTTPOpts.ReuseSettings.HMaxRequestTimes,
				HMaxReusableSecs: option.XHTTPOpts.ReuseSettings.HMaxReusableSecs,
			}
			hKeepAlivePeriod = time.Duration(option.XHTTPOpts.ReuseSettings.HKeepAlivePeriod) * time.Second
		}

		cfg := &xhttp.Config{
			Host:                 requestHost,
			Path:                 v.option.XHTTPOpts.Path,
			Mode:                 v.option.XHTTPOpts.Mode,
			Headers:              v.option.XHTTPOpts.Headers,
			NoGRPCHeader:         v.option.XHTTPOpts.NoGRPCHeader,
			XPaddingBytes:        v.option.XHTTPOpts.XPaddingBytes,
			XPaddingObfsMode:     v.option.XHTTPOpts.XPaddingObfsMode,
			XPaddingKey:          v.option.XHTTPOpts.XPaddingKey,
			XPaddingHeader:       v.option.XHTTPOpts.XPaddingHeader,
			XPaddingPlacement:    v.option.XHTTPOpts.XPaddingPlacement,
			XPaddingMethod:       v.option.XHTTPOpts.XPaddingMethod,
			UplinkHTTPMethod:     v.option.XHTTPOpts.UplinkHTTPMethod,
			SessionPlacement:     v.option.XHTTPOpts.SessionPlacement,
			SessionKey:           v.option.XHTTPOpts.SessionKey,
			SessionTable:         v.option.XHTTPOpts.SessionTable,
			SessionLength:        v.option.XHTTPOpts.SessionLength,
			SeqPlacement:         v.option.XHTTPOpts.SeqPlacement,
			SeqKey:               v.option.XHTTPOpts.SeqKey,
			UplinkDataPlacement:  v.option.XHTTPOpts.UplinkDataPlacement,
			UplinkDataKey:        v.option.XHTTPOpts.UplinkDataKey,
			UplinkChunkSize:      v.option.XHTTPOpts.UplinkChunkSize,
			ScMaxEachPostBytes:   v.option.XHTTPOpts.ScMaxEachPostBytes,
			ScMinPostsIntervalMs: v.option.XHTTPOpts.ScMinPostsIntervalMs,
			ReuseConfig:          reuseCfg,
		}

		makeTransport := func() http.RoundTripper {
			return xhttp.NewTransport(
				func(ctx context.Context) (net.Conn, error) {
					return v.dialer.DialContext(ctx, "tcp", v.addr)
				},
				func(ctx context.Context, raw net.Conn, isH2 bool) (net.Conn, error) {
					return v.streamTLSConn(ctx, raw, isH2)
				},
				func(ctx context.Context, cfg *quic.Config) (*quic.Conn, error) {
					host, _, _ := net.SplitHostPort(v.addr)
					tlsOpts := &vmess.TLSConfig{
						Host:              host,
						SkipCertVerify:    v.option.SkipCertVerify,
						NameCertVerify:    v.option.NameCertVerify,
						FingerPrint:       v.option.Fingerprint,
						Certificate:       v.option.Certificate,
						PrivateKey:        v.option.PrivateKey,
						ClientFingerprint: v.option.ClientFingerprint,
						ECH:               v.echConfig,
						Reality:           v.realityConfig,
						NextProtos:        []string{"h3"},
					}
					if v.option.ServerName != "" {
						tlsOpts.Host = v.option.ServerName
					}
					if !v.option.TLS {
						return nil, errors.New("xhttp HTTP/3 requires TLS")
					}
					if securityMode != "" {
						return nil, fmt.Errorf("xhttp HTTP/3 does not support %s", securityMode)
					}
					tlsConfig, err := tlsOpts.ToStdConfig()
					if err != nil {
						return nil, err
					}

					err = v.echConfig.ClientHandle(ctx, tlsConfig)
					if err != nil {
						return nil, err
					}
					_, quicConn, err := common.DialQuic(ctx, v.addr, v.DialOptions(), v.dialer, tlsConfig, cfg, common.DialQuicOption{Early: true})
					if err != nil {
						return nil, err
					}
					return quicConn, nil
				},
				v.option.ALPN,
				hKeepAlivePeriod,
				h2ReceiveWindow,
			)
		}
		var makeDownloadTransport func() http.RoundTripper

		if ds := v.option.XHTTPOpts.DownloadSettings; ds != nil {
			if cfg.Mode == "stream-one" {
				return nil, fmt.Errorf(`xhttp mode "stream-one" cannot be used with download-settings`)
			}

			downloadServer := lo.FromPtrOr(ds.Server, v.option.Server)
			downloadPort := lo.FromPtrOr(ds.Port, v.option.Port)
			downloadTLS := lo.FromPtrOr(ds.TLS, v.option.TLS)
			downloadALPN := lo.FromPtrOr(ds.ALPN, v.option.ALPN)
			downloadSkipCertVerify := lo.FromPtrOr(ds.SkipCertVerify, v.option.SkipCertVerify)
			downloadNameCertVerify := lo.FromPtrOr(ds.NameCertVerify, v.option.NameCertVerify)
			downloadFingerprint := lo.FromPtrOr(ds.Fingerprint, v.option.Fingerprint)
			downloadCertificate := lo.FromPtrOr(ds.Certificate, v.option.Certificate)
			downloadPrivateKey := lo.FromPtrOr(ds.PrivateKey, v.option.PrivateKey)
			downloadServerName := lo.FromPtrOr(ds.ServerName, v.option.ServerName)
			downloadClientFingerprint := lo.FromPtrOr(ds.ClientFingerprint, v.option.ClientFingerprint)
			downloadEchConfig := v.echConfig
			if ds.ECHOpts != nil {
				downloadEchConfig, err = ds.ECHOpts.Parse()
				if err != nil {
					return nil, err
				}
			}
			downloadShadowTLSConfig := v.shadowTLSConfig
			if ds.ShadowTLSOpts != nil {
				downloadShadowTLSConfig, err = ds.ShadowTLSOpts.Parse()
				if err != nil {
					return nil, err
				}
			}
			downloadRestlsConfig := v.restlsConfig
			if ds.RestlsOpts != nil {
				downloadRestlsConfig, err = ds.RestlsOpts.Parse(downloadServerName, downloadClientFingerprint)
				if err != nil {
					return nil, err
				}
			}
			downloadJLSConfig := v.jlsConfig
			if ds.JLSOpts != nil {
				downloadJLSConfig, err = ds.JLSOpts.Parse()
				if err != nil {
					return nil, err
				}
			}
			downloadRealityCfg := v.realityConfig
			if ds.RealityOpts != nil {
				downloadRealityCfg, err = ds.RealityOpts.Parse()
				if err != nil {
					return nil, err
				}
			}
			downloadSecurityModes := make([]string, 0, 4)
			if downloadShadowTLSConfig != nil {
				downloadSecurityModes = append(downloadSecurityModes, "ShadowTLS")
			}
			if downloadRestlsConfig != nil {
				downloadSecurityModes = append(downloadSecurityModes, "Restls")
			}
			if downloadJLSConfig != nil {
				downloadSecurityModes = append(downloadSecurityModes, "JLS")
			}
			if downloadRealityCfg != nil {
				downloadSecurityModes = append(downloadSecurityModes, "REALITY")
			}
			if len(downloadSecurityModes) > 1 {
				return nil, errors.New("xhttp download-settings security modes are mutually exclusive: " + strings.Join(downloadSecurityModes, ", "))
			}
			downloadSecurityMode := ""
			if len(downloadSecurityModes) == 1 {
				downloadSecurityMode = downloadSecurityModes[0]
			}
			if downloadSecurityMode != "" && !downloadTLS {
				return nil, fmt.Errorf("xhttp download-settings: %s requires TLS", downloadSecurityMode)
			}

			downloadAddr := net.JoinHostPort(downloadServer, strconv.Itoa(downloadPort))

			downloadHost := lo.FromPtrOr(ds.Host, v.option.XHTTPOpts.Host)
			if downloadHost == "" {
				if downloadServerName != "" {
					downloadHost = downloadServerName
				} else {
					downloadHost = downloadServer
				}
				if ip, err := netip.ParseAddr(downloadHost); err == nil && ip.Is6() {
					downloadHost = "[" + downloadHost + "]"
				}
			}

			downloadHKeepAlivePeriod := hKeepAlivePeriod
			downloadH2ReceiveWindow := lo.FromPtrOr(ds.MaxReceiveBufferPerStream, h2ReceiveWindow)
			if downloadH2ReceiveWindow < 0 || int64(downloadH2ReceiveWindow) > 1<<31-1 {
				return nil, fmt.Errorf("xhttp download-settings.max-receive-buffer-per-stream must be between 0 and 2147483647 bytes")
			}

			downloadCfg := *cfg // make a copy
			downloadCfg.Host = downloadHost
			downloadCfg.Path = lo.FromPtrOr(ds.Path, v.option.XHTTPOpts.Path)
			downloadCfg.Headers = lo.FromPtrOr(ds.Headers, v.option.XHTTPOpts.Headers)

			if ds.ReuseSettings != nil {
				downloadCfg.ReuseConfig = &xhttp.ReuseConfig{
					MaxConcurrency:   ds.ReuseSettings.MaxConcurrency,
					MaxConnections:   ds.ReuseSettings.MaxConnections,
					CMaxReuseTimes:   ds.ReuseSettings.CMaxReuseTimes,
					HMaxRequestTimes: ds.ReuseSettings.HMaxRequestTimes,
					HMaxReusableSecs: ds.ReuseSettings.HMaxReusableSecs,
				}
				downloadHKeepAlivePeriod = time.Duration(ds.ReuseSettings.HKeepAlivePeriod) * time.Second
			}

			cfg.DownloadConfig = &downloadCfg

			makeDownloadTransport = func() http.RoundTripper {
				return xhttp.NewTransport(
					func(ctx context.Context) (net.Conn, error) {
						return v.dialer.DialContext(ctx, "tcp", downloadAddr)
					},
					func(ctx context.Context, conn net.Conn, isH2 bool) (net.Conn, error) {
						if downloadTLS {
							host, _, _ := net.SplitHostPort(downloadAddr)

							tlsOpts := vmess.TLSConfig{
								Host:              host,
								SkipCertVerify:    downloadSkipCertVerify,
								NameCertVerify:    downloadNameCertVerify,
								FingerPrint:       downloadFingerprint,
								Certificate:       downloadCertificate,
								PrivateKey:        downloadPrivateKey,
								ClientFingerprint: downloadClientFingerprint,
								ECH:               downloadEchConfig,
								ShadowTLS:         downloadShadowTLSConfig,
								Restls:            downloadRestlsConfig,
								JLS:               downloadJLSConfig,
								Reality:           downloadRealityCfg,
								NextProtos:        downloadALPN,
							}

							if isH2 {
								tlsOpts.NextProtos = []string{"h2"}
							}

							if downloadServerName != "" {
								tlsOpts.Host = downloadServerName
							}

							return vmess.StreamTLSConn(ctx, conn, &tlsOpts)
						}

						return conn, nil
					},
					func(ctx context.Context, cfg *quic.Config) (*quic.Conn, error) {
						host, _, _ := net.SplitHostPort(downloadAddr)
						tlsOpts := &vmess.TLSConfig{
							Host:              host,
							SkipCertVerify:    downloadSkipCertVerify,
							NameCertVerify:    downloadNameCertVerify,
							FingerPrint:       downloadFingerprint,
							Certificate:       downloadCertificate,
							PrivateKey:        downloadPrivateKey,
							ClientFingerprint: downloadClientFingerprint,
							ECH:               downloadEchConfig,
							Reality:           downloadRealityCfg,
							NextProtos:        []string{"h3"},
						}
						if downloadServerName != "" {
							tlsOpts.Host = downloadServerName
						}
						if !downloadTLS {
							return nil, errors.New("xhttp HTTP/3 requires TLS")
						}
						if downloadSecurityMode != "" {
							return nil, fmt.Errorf("xhttp HTTP/3 does not support %s", downloadSecurityMode)
						}
						tlsConfig, err := tlsOpts.ToStdConfig()
						if err != nil {
							return nil, err
						}

						err = downloadEchConfig.ClientHandle(ctx, tlsConfig)
						if err != nil {
							return nil, err
						}
						_, quicConn, err := common.DialQuic(ctx, downloadAddr, v.DialOptions(), v.dialer, tlsConfig, cfg, common.DialQuicOption{Early: true})
						if err != nil {
							return nil, err
						}
						return quicConn, nil
					},
					downloadALPN,
					downloadHKeepAlivePeriod,
					downloadH2ReceiveWindow,
				)
			}
		}

		v.xhttpClient, err = xhttp.NewClient(cfg, makeTransport, makeDownloadTransport, v.realityConfig != nil)
		if err != nil {
			return nil, err
		}
	}

	return v, nil
}
