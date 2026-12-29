package link

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/metacubex/mihomo/transport/nakis/internal/config"
	"github.com/metacubex/mihomo/transport/nakis/internal/secure"
)

const linkScheme = "nakis://"

type Bud struct {
	Name   string
	Config config.Client
}

func esc(s string) string {
	s = url.QueryEscape(s)
	for _, p := range [][2]string{{"%2C", ","}, {"%3A", ":"}, {"%5B", "["}, {"%5D", "]"}} {
		s = strings.ReplaceAll(s, p[0], p[1])
	}
	return s
}

func unb64(s string) ([]byte, error) {
	s = strings.TrimRight(strings.TrimSpace(s), "=")
	s = strings.ReplaceAll(s, " ", "+")
	s = strings.NewReplacer("-", "+", "_", "/").Replace(s)
	return base64.RawStdEncoding.DecodeString(s)
}

func MakeLink(c config.Client, name string) (string, error) {
	if err := c.Tidy(); err != nil {
		return "", err
	}
	servers := strings.Split(c.Server, ",")
	var b strings.Builder
	b.WriteString(linkScheme)
	b.WriteString(c.Key)
	b.WriteByte('@')
	b.WriteString(servers[0])
	sep := byte('?')
	add := func(k, v string) {
		b.WriteByte(sep)
		sep = '&'
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(esc(v))
	}
	if c.Security == "enc" {
		add("security", "enc")
	}
	if c.SNI != "" {
		add("sni", c.SNI)
	}
	if len(c.TLSPins) > 0 {
		add("pin", strings.Join(c.TLSPins, ","))
	}
	if c.ECHConfig != "" {
		raw, err := base64.StdEncoding.DecodeString(c.ECHConfig)
		if err != nil {
			return "", fmt.Errorf("ech_config: %w", err)
		}
		add("ech", base64.RawURLEncoding.EncodeToString(raw))
	}
	if len(servers) > 1 {
		add("alt", strings.Join(servers[1:], ","))
	}
	if name != "" {
		b.WriteByte('#')
		b.WriteString(url.PathEscape(name))
	}
	return b.String(), nil
}

func ReadLink(s string) (Bud, error) {
	var n Bud
	s = strings.TrimSpace(s)
	if len(s) < len(linkScheme) || !strings.EqualFold(s[:len(linkScheme)], linkScheme) {
		return n, errors.New("not a nakis:// link")
	}
	u, err := url.Parse(linkScheme + s[len(linkScheme):])
	if err != nil {
		return n, fmt.Errorf("bad link: %w", err)
	}
	if u.User == nil || u.User.Username() == "" {
		return n, errors.New("link has no key before the @")
	}
	if u.Opaque != "" || (u.Path != "" && u.Path != "/") {
		return n, errors.New("link must not carry a path")
	}
	if _, has := u.User.Password(); has {
		return n, errors.New("link must not carry a password")
	}
	if u.Hostname() == "" || u.Port() == "" {
		return n, errors.New("link needs host:port")
	}
	if p, err := strconv.Atoi(u.Port()); err != nil || p < 1 || p > 65535 {
		return n, fmt.Errorf("bad port %q", u.Port())
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return n, fmt.Errorf("bad query: %w", err)
	}
	allowed := map[string]bool{"security": true, "sni": true, "pin": true, "ech": true, "alt": true}
	for k, vals := range q {
		if !allowed[k] {
			return n, fmt.Errorf("unknown link parameter %q", k)
		}
		if len(vals) != 1 {
			return n, fmt.Errorf("duplicate link parameter %q", k)
		}
		if vals[0] == "" {
			return n, fmt.Errorf("link parameter %q must not be empty", k)
		}
	}
	c := config.CozyClient()
	c.Key = u.User.Username()
	c.Server = net.JoinHostPort(u.Hostname(), u.Port())
	if alt := q.Get("alt"); alt != "" {
		c.Server += "," + alt
	}
	if v := q.Get("security"); v != "" {
		switch v {
		case "tls", "enc":
			c.Security = v
		default:
			return n, fmt.Errorf("security: want tls or enc, got %q", v)
		}
	}
	if v := q.Get("sni"); v != "" {
		c.SNI = v
	}
	if v := q.Get("pin"); v != "" {
		c.TLSPins = strings.Split(v, ",")
	}
	if v := q.Get("ech"); v != "" {
		raw, err := unb64(v)
		if err != nil || len(raw) < 4 {
			return n, errors.New("ech is not valid base64")
		}
		c.ECHConfig = base64.StdEncoding.EncodeToString(raw)
	}
	if err := c.Tidy(); err != nil {
		return n, err
	}
	n.Config = c
	n.Name = u.Fragment
	return n, nil
}

func ReadSub(body []byte) ([]Bud, []error) {
	text := strings.TrimSpace(strings.TrimPrefix(string(body), "\xef\xbb\xbf"))
	if !strings.Contains(strings.ToLower(text), linkScheme) {
		compact := strings.Join(strings.Fields(text), "")
		if raw, err := unb64(compact); err == nil {
			text = string(raw)
		}
	}
	var nodes []Bud
	var errs []error
	for i, line := range strings.Split(strings.ReplaceAll(text, "\r", ""), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !strings.HasPrefix(strings.ToLower(line), linkScheme) {
			continue
		}
		node, err := ReadLink(line)
		if err != nil {
			errs = append(errs, fmt.Errorf("line %d: %w", i+1, err))
			continue
		}
		nodes = append(nodes, node)
	}
	return nodes, errs
}

func MakeBud(s config.Server, host, sni string, port int) (config.Client, error) {
	c := config.CozyClient()
	c.Key = s.Key
	if port == 0 {
		_, p, err := net.SplitHostPort(s.Listen)
		if err != nil {
			return c, err
		}
		if port, err = strconv.Atoi(p); err != nil {
			return c, err
		}
	}
	c.Server = net.JoinHostPort(host, strconv.Itoa(port))
	if s.Security == "enc" {
		c.Security = "enc"
		return c, c.Tidy()
	}
	c.SNI = sni
	if s.TLSCert != "" {
		data, err := os.ReadFile(s.TLSCert)
		if err != nil {
			return c, err
		}
		block, _ := pem.Decode(data)
		if block == nil {
			return c, errors.New("tls_cert has no PEM block")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return c, err
		}
		c.TLSPins = []string{secure.Pin(cert)}
	}
	if len(s.ECHKeys) > 0 {
		conf, err := base64.StdEncoding.DecodeString(s.ECHKeys[0].Config)
		if err != nil {
			return c, fmt.Errorf("ech_keys[0].config: %w", err)
		}
		if len(conf) == 0 || len(conf) > 0xffff {
			return c, errors.New("ech_keys[0].config: empty or too large ECHConfig")
		}
		list := binary.BigEndian.AppendUint16(nil, uint16(len(conf)))
		c.ECHConfig = base64.StdEncoding.EncodeToString(append(list, conf...))
	}
	return c, c.Tidy()
}
