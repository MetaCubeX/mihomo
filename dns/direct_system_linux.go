//go:build linux && !android

package dns

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/metacubex/mihomo/component/dialer"
	D "github.com/miekg/dns"
	"github.com/sagernet/netlink"
	"golang.org/x/sys/unix"
)

func readSystemDNSSnapshot(ctx context.Context) (systemDNSSnapshot, error) {
	s := systemDNSSnapshot{}
	if err := ctx.Err(); err != nil {
		return s, err
	}
	// The main table preserves the underlay when TUN policy routing uses its
	// separate table. Never perform a route lookup by sending a probe packet.
	routes, err := netlink.RouteListFiltered(netlink.FAMILY_ALL, &netlink.Route{Table: unix.RT_TABLE_MAIN}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return s, err
	}
	sort.SliceStable(routes, func(i, j int) bool { return routes[i].Priority < routes[j].Priority })
	for _, r := range routes {
		s.key += fmt.Sprint(r.LinkIndex, r.Dst, r.Gw, r.Priority, r.Table)
		if r.Type != unix.RTN_UNICAST {
			continue
		}
		if r.Dst != nil {
			ones, _ := r.Dst.Mask.Size()
			if ones != 0 {
				continue
			}
		}
		iface, e := net.InterfaceByIndex(r.LinkIndex)
		if e != nil {
			return s, e
		}
		if iface.Flags&net.FlagUp != 0 && iface.Flags&net.FlagLoopback == 0 && s.defaultInterface == "" {
			s.defaultInterface = iface.Name
		}
	}
	if s.defaultInterface == "" {
		return s, errors.New("Linux has no usable main-table default route")
	}
	data, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return s, err
	}
	config, err := D.ClientConfigFromReader(bytes.NewReader(data))
	if err != nil {
		return s, err
	}
	path, _ := filepath.EvalSymlinks("/etc/resolv.conf")
	resolved := strings.HasPrefix(path, "/run/systemd/resolve/")
	for _, server := range config.Servers {
		if server == "127.0.0.53" || server == "127.0.0.54" {
			resolved = true
		}
	}
	if resolved {
		s, err = readResolvedSnapshot(ctx, s)
		if err != nil {
			return s, fmt.Errorf("read systemd-resolved upstream configuration: %w", err)
		}
	} else {
		if len(config.Servers) == 0 {
			return s, errors.New("resolv.conf contains no nameservers; refusing public DNS fallback")
		}
		s.search = config.Search
		s.resolvers = []systemDNSRoute{{servers: config.Servers, iface: s.defaultInterface, port: config.Port, primary: true}}
		s.key += string(data)
	}
	return addSystemNetworkIdentity(s)
}

type resolvedServer struct {
	Index   int32
	Family  int32
	Address []byte
}
type resolvedDomain struct {
	Index     int32
	Name      string
	RouteOnly bool
}

func resolvedProperties(ctx context.Context, conn *dbus.Conn, path dbus.ObjectPath, iface string) (map[string]dbus.Variant, error) {
	var p map[string]dbus.Variant
	err := conn.Object("org.freedesktop.resolve1", path).CallWithContext(ctx, "org.freedesktop.DBus.Properties.GetAll", 0, iface).Store(&p)
	return p, err
}

func readResolvedSnapshot(ctx context.Context, s systemDNSSnapshot) (systemDNSSnapshot, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return s, err
	}
	defer conn.Close()
	props, err := resolvedProperties(ctx, conn, "/org/freedesktop/resolve1", "org.freedesktop.resolve1.Manager")
	if err != nil {
		return s, err
	}
	var servers []resolvedServer
	var domains []resolvedDomain
	if err := dbus.Store([]interface{}{props["DNS"].Value()}, &servers); err != nil {
		return s, err
	}
	if err := dbus.Store([]interface{}{props["Domains"].Value()}, &domains); err != nil {
		return s, err
	}
	if len(servers) == 0 {
		return s, errors.New("systemd-resolved has no configured upstream; compiled-in fallback is not system configuration")
	}
	grouped := map[int32][]string{}
	var order []int32
	for _, server := range servers {
		ip, ok := netip.AddrFromSlice(server.Address)
		if !ok {
			return s, errors.New("invalid systemd DNS address")
		}
		if _, ok := grouped[server.Index]; !ok {
			order = append(order, server.Index)
		}
		grouped[server.Index] = append(grouped[server.Index], ip.String())
	}
	for _, index := range order {
		p := props
		iface := s.defaultInterface
		defaultRoute := index == 0
		if index != 0 {
			device, err := net.InterfaceByIndex(int(index))
			if err != nil {
				return s, err
			}
			iface = device.Name
			var path dbus.ObjectPath
			if err := conn.Object("org.freedesktop.resolve1", "/org/freedesktop/resolve1").CallWithContext(ctx, "org.freedesktop.resolve1.Manager.GetLink", 0, index).Store(&path); err != nil {
				return s, err
			}
			p, err = resolvedProperties(ctx, conn, path, "org.freedesktop.resolve1.Link")
			if err != nil {
				return s, err
			}
			var ok bool
			defaultRoute, ok = p["DefaultRoute"].Value().(bool)
			if !ok {
				return s, errors.New("systemd-resolved does not expose DNS DefaultRoute")
			}
		}
		blocked := ""
		for _, name := range []string{"DNSOverTLS", "DNSSEC"} {
			value, ok := p[name].Value().(string)
			if !ok {
				return s, fmt.Errorf("systemd-resolved has no %s policy", name)
			}
			if value != "no" && value != "" {
				blocked = "systemd-resolved " + name + "=" + value + " requires a policy-preserving transport; refusing plaintext/validation downgrade"
			}
		}
		route := systemDNSRoute{servers: grouped[index], iface: iface, port: "53", primary: true, unavailable: blocked}
		if defaultRoute {
			s.resolvers = append(s.resolvers, route)
		}
		for _, domain := range domains {
			if domain.Index != index {
				continue
			}
			scoped := route
			scoped.primary = false
			scoped.domain = strings.Trim(domain.Name, ".")
			if scoped.domain == "" {
				scoped.primary = true
			}
			s.resolvers = append(s.resolvers, scoped)
			if !domain.RouteOnly {
				s.search = append(s.search, domain.Name)
			}
		}
	}
	if len(s.resolvers) == 0 {
		return s, errors.New("systemd-resolved reports no applicable DNS routes")
	}
	s.key += fmt.Sprint(s.resolvers, s.search)
	return s, nil
}

func systemDNSControl(ifaceName string) (func(string, string, syscall.RawConn) error, error) {
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil, err
	}
	if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
		return nil, fmt.Errorf("unsafe DNS interface %s", ifaceName)
	}
	return func(_, _ string, raw syscall.RawConn) error {
		var inner error
		err := raw.Control(func(fd uintptr) {
			inner = unix.BindToDevice(int(fd), ifaceName)
			if inner != nil {
				return
			}
			// Same output mark used by the core's existing auto-redirect bypass rules.
			// Binding alone does not bypass Linux nftables/iptables redirection.
			if mark := dialer.DefaultRoutingMark.Load(); mark != 0 {
				inner = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(mark))
			}
		})
		if err != nil {
			return err
		}
		return inner
	}, nil
}

func dialSystemDNS(ctx context.Context, network, address, iface string) (net.Conn, error) {
	control, err := systemDNSControl(iface)
	if err != nil {
		return nil, err
	}
	return (&net.Dialer{Control: control}).DialContext(ctx, network, address)
}
