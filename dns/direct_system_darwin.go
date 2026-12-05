package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// scutil reads macOS's live DNS configuration, including supplemental domain
// resolvers and interface scopes, unlike /etc/resolv.conf. No shell is involved.
func readSystemDNSSnapshot(ctx context.Context) (systemDNSSnapshot, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	dns, err := exec.CommandContext(ctx, "/usr/sbin/scutil", "--dns").Output()
	if err != nil {
		return systemDNSSnapshot{}, err
	}
	route, err := exec.CommandContext(ctx, "/sbin/route", "-n", "get", "default").Output()
	if err != nil {
		route, err = exec.CommandContext(ctx, "/sbin/route", "-n", "get", "-inet6", "default").Output()
	}
	if err != nil {
		return systemDNSSnapshot{}, fmt.Errorf("read default network interface: %w", err)
	}
	iface := ""
	for _, line := range strings.Split(string(route), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "interface:" {
			iface = fields[1]
		}
	}
	if iface == "" {
		return systemDNSSnapshot{}, errors.New("missing default network interface")
	}
	snapshot, err := parseSystemDNS(string(dns), iface)
	if err != nil {
		return snapshot, err
	}
	// Include the route (gateway) and interface addresses for DHCP/network changes
	// that keep the same DNS servers and interface name.
	snapshot.key = string(dns) + string(route)
	interfaces, err := net.Interfaces()
	if err != nil {
		return snapshot, err
	}
	for _, iface := range interfaces {
		addresses, err := iface.Addrs()
		if err != nil {
			return snapshot, err
		}
		snapshot.key += fmt.Sprint(iface.Index, iface.Name, iface.Flags, addresses)
		for _, address := range addresses {
			if prefix, err := netip.ParsePrefix(address.String()); err == nil {
				snapshot.localAddresses = append(snapshot.localAddresses, prefix.Addr())
			}
		}
	}
	return snapshot, nil
}

func systemDNSControl(ifaceName string) (func(string, string, syscall.RawConn) error, error) {
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil, err
	}
	if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
		return nil, fmt.Errorf("unsafe DNS interface %s", ifaceName)
	}
	return func(network, _ string, raw syscall.RawConn) error {
		var bindErr error
		err := raw.Control(func(fd uintptr) {
			if strings.HasSuffix(network, "6") {
				bindErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, iface.Index)
			} else {
				bindErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, iface.Index)
			}
		})
		if err != nil {
			return err
		}
		return bindErr // never retry without the binding
	}, nil
}

func dialSystemDNS(ctx context.Context, network, address, iface string) (net.Conn, error) {
	control, err := systemDNSControl(iface)
	if err != nil {
		return nil, err
	}
	return (&net.Dialer{Control: control}).DialContext(ctx, network, address)
}
