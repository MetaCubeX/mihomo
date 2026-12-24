package config

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/metacubex/mihomo/transport/nakis/internal/paw"
	"github.com/metacubex/mihomo/transport/nakis/internal/protocol"
	"github.com/metacubex/mihomo/transport/nakis/internal/secure"
)

type Client struct {
	Listen      string   `json:"listen"`
	Server      string   `json:"server"`
	Key         string   `json:"key"`
	Security    string   `json:"security"`
	LogLevel    string   `json:"log_level"`
	SNI         string   `json:"sni"`
	TLSPins     []string `json:"tls_pins"`
	ECHConfig   string   `json:"ech_config"`
	DoH         []string `json:"doh"`
	MaxCarriers int      `json:"max_carriers"`
	MaxStreams  int      `json:"max_streams"`
	Window      int      `json:"window"`
	MaxWindow   int      `json:"max_window"`
	SendPack    int      `json:"send_pack"`
	SendTail    int      `json:"send_tail"`
	ShapeUp     [][2]int `json:"shape_up"`
}

type Server struct {
	Listen     string       `json:"listen"`
	Key        string       `json:"key"`
	Security   string       `json:"security"`
	DoH        []string     `json:"doh"`
	LogLevel   string       `json:"log_level"`
	TLSCert    string       `json:"tls_cert"`
	TLSKey     string       `json:"tls_key"`
	ECHKeys    []secure.ECH `json:"ech_keys"`
	MaxStreams int          `json:"max_streams"`
	Window     int          `json:"window"`
	MaxWindow  int          `json:"max_window"`
	SendPack   int          `json:"send_pack"`
	SendTail   int          `json:"send_tail"`
	ShapeUp    [][2]int     `json:"shape_up"`
}

func CozyClient() Client {
	return Client{
		Security:    "tls",
		MaxCarriers: 32,
		MaxStreams:  128,
		Window:      256 << 10,
		MaxWindow:   8 << 20,
		SendPack:    20 << 10,
		SendTail:    512,
		Listen:      "127.0.0.1:1080",
		LogLevel:    "info",
	}
}

func CozyServer() Server {
	return Server{
		Security:   "tls",
		MaxStreams: 1024,
		Window:     256 << 10,
		MaxWindow:  8 << 20,
		SendPack:   32 << 10,
		SendTail:   512,
		Listen:     "0.0.0.0:8443",
		LogLevel:   "info",
	}
}

func decode(path string, dst any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read file: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("parse json: %w", err)
	}
	if dec.Decode(&struct{}{}) != io.EOF {
		return errors.New("trailing data after json")
	}
	return nil
}

func ReadClient(path string) (Client, error) {
	cfg := CozyClient()
	if err := decode(path, &cfg); err != nil {
		return cfg, err
	}
	return cfg, cfg.Tidy()
}

func ReadServer(path string) (Server, error) {
	cfg := CozyServer()
	if err := decode(path, &cfg); err != nil {
		return cfg, err
	}
	return cfg, cfg.Tidy()
}

func MendListen(addr string) string {
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	i := strings.LastIndex(addr, ":")
	if i <= 0 {
		return addr
	}
	host, port := addr[:i], addr[i+1:]
	if port == "" || net.ParseIP(host) == nil {
		return addr
	}
	return net.JoinHostPort(host, port)
}

func normHost(h string) (string, error) {
	h = strings.TrimSpace(h)
	if h == "" {
		return "", errors.New("host is empty")
	}
	if strings.ContainsRune(h, '%') {
		return "", fmt.Errorf("host %q must not carry a zone", h)
	}
	if a, err := netip.ParseAddr(h); err == nil {
		return a.String(), nil
	}
	h = strings.TrimSuffix(h, ".")
	if !protocol.GoodName(h) {
		return "", fmt.Errorf("host %q is not a valid name", h)
	}
	return strings.ToLower(h), nil
}

func normListen(addr string, allowZero bool) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		if allowZero {
			return fmt.Errorf("port %q must be 0-65535", port)
		}
		return errors.New("port must be 1-65535")
	}
	if n == 0 && !allowZero {
		return errors.New("port must be 1-65535")
	}
	if host != "" {
		if _, err := normHost(host); err != nil {
			return err
		}
	}
	return nil
}

func normServer(s string) (string, error) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(s))
	if err != nil {
		return "", fmt.Errorf("server %q: %w", s, err)
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n < 1 {
		return "", fmt.Errorf("server %q: port must be 1-65535", s)
	}
	if host, err = normHost(host); err != nil {
		return "", fmt.Errorf("server %q: %w", s, err)
	}
	return net.JoinHostPort(host, strconv.Itoa(int(n))), nil
}

func normServers(list string) (string, error) {
	if strings.TrimSpace(list) == "" {
		return "", errors.New("server is required")
	}
	var out []string
	seen := map[string]bool{}
	for _, item := range strings.Split(list, ",") {
		if strings.TrimSpace(item) == "" {
			return "", errors.New("server: empty entry")
		}
		s, err := normServer(item)
		if err != nil {
			return "", err
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return strings.Join(out, ","), nil
}

func normSecurity(s string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return "tls", nil
	}
	if s != "tls" && s != "enc" {
		return "", fmt.Errorf("security must be \"tls\" or \"enc\", got %q", s)
	}
	return s, nil
}

func checkTune(streams, window, maxWindow int) error {
	if err := okRange("max_streams", streams, 1, 8192); err != nil {
		return err
	}
	if err := okRange("window", window, 16<<10, 256<<20); err != nil {
		return err
	}
	return okRange("max_window", maxWindow, window, 256<<20)
}

func checkPack(pack, tail int) error {
	if err := okRange("send_pack", pack, 1024, 65535); err != nil {
		return err
	}
	return okRange("send_tail", tail, 0, pack-1)
}

func (c *Client) Tidy() error {
	if c.Server == "" {
		return errors.New("server is required")
	}
	k, err := paw.Pick(c.Key)
	if err != nil {
		return fmt.Errorf("key: %w", err)
	}
	c.Key = k.String()
	if c.Server, err = normServers(c.Server); err != nil {
		return err
	}
	if c.Security, err = normSecurity(c.Security); err != nil {
		return err
	}
	c.Listen = MendListen(c.Listen)
	if err := normListen(c.Listen, true); err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	if err := okRange("max_carriers", c.MaxCarriers, 1, 256); err != nil {
		return err
	}
	if err := checkTune(c.MaxStreams, c.Window, c.MaxWindow); err != nil {
		return err
	}
	switch c.Security {
	case "tls":
		if c.SNI != "" {
			if c.SNI, err = normHost(c.SNI); err != nil {
				return fmt.Errorf("sni: %w", err)
			}
		}
		if c.SNI == "" && len(c.TLSPins) == 0 {
			return errors.New("tls needs \"sni\" or \"tls_pins\"")
		}
		for i, p := range c.TLSPins {
			n, err := secure.CleanPin(p)
			if err != nil {
				return fmt.Errorf("tls_pins[%d]: %w", i, err)
			}
			c.TLSPins[i] = n
		}
		if c.ECHConfig != "" {
			raw, err := base64.StdEncoding.DecodeString(c.ECHConfig)
			if err != nil || len(raw) == 0 {
				return errors.New("ech_config: invalid base64 ECHConfigList")
			}
		}
		if c.ECHConfig != "" && c.SNI == "" {
			return errors.New("ech needs \"sni\"")
		}
	case "enc":
		if c.SNI != "" || len(c.TLSPins) != 0 || c.ECHConfig != "" {
			return errors.New("TLS fields are not supported with security \"enc\"")
		}
	}
	if err := checkPack(c.SendPack, c.SendTail); err != nil {
		return err
	}
	if err := shapeOK(c.ShapeUp); err != nil {
		return err
	}
	if err := dohOK(c.DoH); err != nil {
		return err
	}
	_, err = ReadLevel(c.LogLevel)
	return err
}

func (s *Server) Tidy() error {
	key, err := paw.Pick(s.Key)
	if err != nil {
		return fmt.Errorf("key: %w", err)
	}
	s.Key = key.String()
	if s.Security, err = normSecurity(s.Security); err != nil {
		return err
	}
	s.Listen = MendListen(s.Listen)
	if err := normListen(s.Listen, false); err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	if _, err := ReadLevel(s.LogLevel); err != nil {
		return err
	}
	if err := checkTune(s.MaxStreams, s.Window, s.MaxWindow); err != nil {
		return err
	}
	switch s.Security {
	case "tls":
		for i, k := range s.ECHKeys {
			if err := b64NonEmpty(k.Config); err != nil {
				return fmt.Errorf("ech_keys[%d].config: %w", i, err)
			}
			if err := b64NonEmpty(k.Key); err != nil {
				return fmt.Errorf("ech_keys[%d].key: %w", i, err)
			}
		}
		if s.TLSCert == "" || s.TLSKey == "" {
			return errors.New("tls needs tls_cert and tls_key (make them with: nakis cert)")
		}
	case "enc":
		if s.TLSCert != "" || s.TLSKey != "" || len(s.ECHKeys) != 0 {
			return errors.New("TLS fields are not supported with security \"enc\"")
		}
	}
	if err := checkPack(s.SendPack, s.SendTail); err != nil {
		return err
	}
	if err := shapeOK(s.ShapeUp); err != nil {
		return err
	}
	return dohOK(s.DoH)
}

func b64NonEmpty(s string) error {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(raw) == 0 {
		return errors.New("invalid base64")
	}
	return nil
}

func ReadLevel(name string) (slog.Level, error) {
	var l slog.Level
	if name == "" {
		return slog.LevelInfo, nil
	}
	if err := l.UnmarshalText([]byte(name)); err != nil {
		return l, fmt.Errorf("log_level %q: want debug, info, warn or error", name)
	}
	return l, nil
}

func okRange(name string, v, lo, hi int) error {
	if v < lo || v > hi {
		return fmt.Errorf("%s must be %d..%d, got %d", name, lo, hi, v)
	}
	return nil
}

func shapeOK(plan [][2]int) error {
	if len(plan) > 8 {
		return errors.New("shape_up supports at most 8 ranges")
	}
	for _, r := range plan {
		if r[0] < 1 || r[1] < r[0] || r[1] > 16382 {
			return errors.New("shape_up range invalid")
		}
	}
	return nil
}

func dohOK(list []string) error {
	for _, s := range list {
		u, err := url.Parse(s)
		if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || strings.TrimSpace(s) != s {
			return fmt.Errorf("doh %q: must be an https:// URL", s)
		}
		if _, err := url.ParseQuery(u.RawQuery); err != nil {
			return fmt.Errorf("doh %q: invalid query: %w", s, err)
		}
		if _, err := normHost(u.Hostname()); err != nil {
			return fmt.Errorf("doh %q: %w", s, err)
		}
		if port := u.Port(); port != "" {
			n, err := strconv.ParseUint(port, 10, 16)
			if err != nil || n == 0 {
				return fmt.Errorf("doh %q: port must be 1-65535", s)
			}
		}
	}
	return nil
}
