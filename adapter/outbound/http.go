package outbound

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/component/ca"
	C "github.com/metacubex/mihomo/constant"

	"github.com/metacubex/http"
	"github.com/metacubex/tls"
)

type Http struct {
	*Base
	user      string
	pass      string
	tlsConfig *tls.Config
	option    *HttpOption
}

type HttpOption struct {
	BasicOption
	Name           string            `proxy:"name"`
	Server         string            `proxy:"server"`
	Port           int               `proxy:"port"`
	UserName       string            `proxy:"username,omitempty"`
	Password       string            `proxy:"password,omitempty"`
	TLS            bool              `proxy:"tls,omitempty"`
	SNI            string            `proxy:"sni,omitempty"`
	SkipCertVerify bool              `proxy:"skip-cert-verify,omitempty"`
	NameCertVerify string            `proxy:"name-cert-verify,omitempty"`
	Fingerprint    string            `proxy:"fingerprint,omitempty"`
	Certificate    string            `proxy:"certificate,omitempty"`
	PrivateKey     string            `proxy:"private-key,omitempty"`
	Headers        map[string]string `proxy:"headers,omitempty"`
	UDP            bool              `proxy:"udp,omitempty"`
}

// StreamConnContext implements C.ProxyAdapter
func (h *Http) StreamConnContext(ctx context.Context, c net.Conn, metadata *C.Metadata) (net.Conn, error) {
	c, err := h.tlsHandshake(ctx, c)
	if err != nil {
		return nil, err
	}

	// The proxy may send the target's first bytes right behind its response.
	// They can end up in br, so the returned conn reads them first.
	br := bufio.NewReader(c)
	if err := h.shakeHandContext(ctx, c, br, metadata); err != nil {
		return nil, err
	}
	return N.WarpConnWithBioReader(c, br), nil
}

// DialContext implements C.ProxyAdapter
func (h *Http) DialContext(ctx context.Context, metadata *C.Metadata) (_ C.Conn, err error) {
	c, err := h.dialer.DialContext(ctx, "tcp", h.addr)
	if err != nil {
		return nil, fmt.Errorf("%s connect error: %w", h.addr, err)
	}

	defer func(c net.Conn) {
		safeConnClose(c, err)
	}(c)

	c, err = h.StreamConnContext(ctx, c, metadata)
	if err != nil {
		return nil, err
	}

	return NewConn(c, h), nil
}

// ListenPacketContext implements C.ProxyAdapter
func (h *Http) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (_ C.PacketConn, err error) {
	if err = h.ResolveUDP(ctx, metadata); err != nil {
		return nil, err
	}
	c, err := h.dialer.DialContext(ctx, "tcp", h.addr)
	if err != nil {
		return nil, fmt.Errorf("%s connect error: %w", h.addr, err)
	}

	defer func(c net.Conn) {
		safeConnClose(c, err)
	}(c)

	c, err = h.tlsHandshake(ctx, c)
	if err != nil {
		return nil, err
	}
	br := bufio.NewReader(c)
	if err = h.bindUDPContext(ctx, c, br); err != nil {
		return nil, err
	}
	return NewPacketConn(newHttpPacketConn(c, br), h), nil
}

func (h *Http) tlsHandshake(ctx context.Context, c net.Conn) (net.Conn, error) {
	if h.tlsConfig == nil {
		return c, nil
	}
	cc := tls.Client(c, h.tlsConfig)
	if err := cc.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("%s connect error: %w", h.addr, err)
	}
	return cc, nil
}

// ProxyInfo implements C.ProxyAdapter
func (h *Http) ProxyInfo() C.ProxyInfo {
	info := h.Base.ProxyInfo()
	info.DialerProxy = h.option.DialerProxy
	return info
}

func (h *Http) shakeHandContext(ctx context.Context, c net.Conn, br *bufio.Reader, metadata *C.Metadata) (err error) {
	if ctx.Done() != nil {
		done := N.SetupContextForConn(ctx, c)
		defer done(&err)
	}

	addr := metadata.RemoteAddress()
	_, err = c.Write(h.buildRequest("CONNECT "+addr+" HTTP/1.1", map[string]string{
		"Host":             addr,
		"Proxy-Connection": "Keep-Alive",
	}))

	if err != nil {
		return err
	}

	resp, err := http.ReadResponse(br, nil)

	if err != nil {
		return err
	}

	if resp.StatusCode == http.StatusOK {
		return nil
	}

	if resp.StatusCode == http.StatusProxyAuthRequired {
		return errors.New("HTTP need auth")
	}

	if resp.StatusCode == http.StatusMethodNotAllowed {
		return errors.New("CONNECT method not allowed by proxy")
	}

	if resp.StatusCode >= http.StatusInternalServerError {
		return errors.New(resp.Status)
	}

	return fmt.Errorf("can not connect remote err code: %d", resp.StatusCode)
}

func (h *Http) buildRequest(requestLine string, headers map[string]string) []byte {
	tempHeaders := map[string]string{
		"User-Agent": "Go-http-client/1.1",
	}
	for key, value := range headers {
		tempHeaders[key] = value
	}

	for key, value := range h.option.Headers {
		tempHeaders[key] = value
	}

	if h.user != "" && h.pass != "" {
		auth := h.user + ":" + h.pass
		tempHeaders["Proxy-Authorization"] = "Basic " + base64.StdEncoding.EncodeToString([]byte(auth))
	}

	HeaderString := requestLine + "\r\n"
	for key, value := range tempHeaders {
		HeaderString += key + ": " + value + "\r\n"
	}
	HeaderString += "\r\n"
	return []byte(HeaderString)
}

// bindUDPContext opens a bound UDP proxying tunnel (draft-ietf-masque-connect-udp-listen).
func (h *Http) bindUDPContext(ctx context.Context, c net.Conn, br *bufio.Reader) (err error) {
	if ctx.Done() != nil {
		done := N.SetupContextForConn(ctx, c)
		defer done(&err)
	}

	_, err = c.Write(h.buildRequest("GET /.well-known/masque/udp/%2A/%2A/ HTTP/1.1", map[string]string{
		"Host":             h.addr,
		"Connection":       "Upgrade",
		"Upgrade":          "connect-udp",
		"Capsule-Protocol": "?1",
		"Connect-UDP-Bind": "?1",
	}))
	if err != nil {
		return err
	}

	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return err
	}

	if resp.StatusCode == http.StatusProxyAuthRequired {
		return errors.New("HTTP need auth")
	}

	if resp.StatusCode != http.StatusSwitchingProtocols {
		return fmt.Errorf("can not bind udp err code: %d", resp.StatusCode)
	}

	bind, _, _ := strings.Cut(resp.Header.Get("Connect-UDP-Bind"), ";")
	if !strings.EqualFold(resp.Header.Get("Upgrade"), "connect-udp") || strings.TrimSpace(bind) != "?1" {
		return errors.New("Connect-UDP-Bind not supported by proxy")
	}
	return nil
}

func NewHttp(option HttpOption) (*Http, error) {
	var tlsConfig *tls.Config
	if option.TLS {
		sni := option.Server
		if option.SNI != "" {
			sni = option.SNI
		}
		var err error
		tlsConfig, err = ca.GetTLSConfig(ca.Option{
			TLSConfig: &tls.Config{
				InsecureSkipVerify: option.SkipCertVerify,
				ServerName:         sni,
			},
			Fingerprint:    option.Fingerprint,
			NameCertVerify: option.NameCertVerify,
			Certificate:    option.Certificate,
			PrivateKey:     option.PrivateKey,
		})
		if err != nil {
			return nil, err
		}
	}

	outbound := &Http{
		Base: NewBase(BaseOption{
			Name:         option.Name,
			Addr:         net.JoinHostPort(option.Server, strconv.Itoa(option.Port)),
			Type:         C.Http,
			ProviderName: option.ProviderName,
			UDP:          option.UDP,
			TFO:          option.TFO,
			MPTCP:        option.MPTCP,
			Interface:    option.Interface,
			RoutingMark:  option.RoutingMark,
			Prefer:       option.IPVersion,
		}),
		user:      option.UserName,
		pass:      option.Password,
		tlsConfig: tlsConfig,
		option:    &option,
	}
	outbound.dialer = option.NewDialer(outbound.DialOptions())
	return outbound, nil
}
