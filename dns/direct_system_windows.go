package dns

import (
	"context"
	"errors"
	"fmt"
	"math/bits"
	"net"
	"net/netip"
	"sort"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// The table layout is the Windows SDK MIB_IPFORWARD_ROW2, not a guessed
// default interface or a hard-coded resolver. Both amd64 and arm64 use this ABI.
type directWinSockaddr struct {
	Family uint16
	Data   [26]byte
}
type directWinPrefix struct {
	Address directWinSockaddr
	Length  uint8
	Padding [3]byte
}
type directWinRoute struct {
	LUID                                               uint64
	Index                                              uint32
	Prefix                                             directWinPrefix
	NextHop                                            directWinSockaddr
	SitePrefix                                         uint8
	Padding                                            [3]byte
	ValidLifetime, PreferredLifetime, Metric, Protocol uint32
	Loopback, Autoconfigure, Publish, Immortal         uint8
	Age, Origin                                        uint32
}

func directWindowsRoutes() ([]directWinRoute, error) {
	if unsafe.Sizeof(directWinRoute{}) != 104 {
		return nil, errors.New("unsupported Windows route ABI")
	}
	dll := windows.NewLazySystemDLL("iphlpapi.dll")
	var table unsafe.Pointer
	result, _, _ := dll.NewProc("GetIpForwardTable2").Call(windows.AF_UNSPEC, uintptr(unsafe.Pointer(&table)))
	if result != 0 {
		return nil, syscall.Errno(result)
	}
	if table == nil {
		return nil, errors.New("missing Windows route table")
	}
	defer dll.NewProc("FreeMibTable").Call(uintptr(table))
	count := *(*uint32)(table)
	if count > 100000 {
		return nil, errors.New("invalid Windows route table size")
	}
	return append([]directWinRoute(nil), unsafe.Slice((*directWinRoute)(unsafe.Add(table, 8)), int(count))...), nil
}

func readSystemDNSSnapshot(ctx context.Context) (systemDNSSnapshot, error) {
	s := systemDNSSnapshot{}
	if err := ctx.Err(); err != nil {
		return s, err
	}
	// An opaque OS policy must never be silently downgraded to plain adapter DNS.
	// Native NRPT/DoH validation is deliberately fail-closed until a transport
	// preserving those policies can be verified on Windows itself.
	if err := checkWindowsDNSPolicies(); err != nil {
		return s, err
	}
	adapters, err := adapterAddresses()
	if err != nil {
		return s, err
	}
	routes, err := directWindowsRoutes()
	if err != nil {
		return s, err
	}
	type candidate struct {
		route  systemDNSRoute
		metric uint64
		suffix string
	}
	var choices []candidate
	for _, a := range adapters {
		if a.OperStatus != windows.IfOperStatusUp || a.IfType == 24 {
			continue
		}
		name := windows.UTF16PtrToString(a.FriendlyName)
		// Only default routes are candidates. The configured DNS is still validated
		// against our TUN and local addresses before sending any packet.
		best := uint64(^uint64(0))
		for _, r := range routes {
			if r.LUID != a.Luid || r.Prefix.Length != 0 || r.Loopback != 0 {
				continue
			}
			metric := uint64(r.Metric) + uint64(a.Ipv4Metric)
			if r.Prefix.Address.Family == windows.AF_INET6 {
				metric = uint64(r.Metric) + uint64(a.Ipv6Metric)
			}
			if metric < best {
				best = metric
			}
			s.key += fmt.Sprint(r.Index, r.Prefix, r.NextHop, r.Metric)
		}
		if best == ^uint64(0) {
			continue
		}
		c := candidate{route: systemDNSRoute{iface: name, port: "53", primary: true}, metric: best, suffix: windows.UTF16PtrToString(a.DnsSuffix)}
		for d := a.FirstDnsServerAddress; d != nil; d = d.Next {
			address, e := d.Address.Sockaddr.Sockaddr()
			if e != nil {
				return s, e
			}
			var ip netip.Addr
			switch address := address.(type) {
			case *syscall.SockaddrInet4:
				ip = netip.AddrFrom4(address.Addr)
			case *syscall.SockaddrInet6:
				ip = netip.AddrFrom16(address.Addr)
				if netip.MustParsePrefix("fec0::/10").Contains(ip) {
					continue
				}
				if address.ZoneId != 0 {
					ip = ip.WithZone(name)
				}
			default:
				continue
			}
			c.route.servers = append(c.route.servers, ip.String())
		}
		if len(c.route.servers) > 0 {
			choices = append(choices, c)
		}
	}
	if len(choices) == 0 {
		return s, errors.New("Windows reports no active default-route DNS adapter")
	}
	sort.SliceStable(choices, func(i, j int) bool { return choices[i].metric < choices[j].metric })
	// Windows can race multiple active links. Reimplementing that would silently
	// mix network scopes. Reject ambiguous equal-cost DNS links instead.
	if len(choices) > 1 && choices[0].metric == choices[1].metric && choices[0].route.iface != choices[1].route.iface {
		return s, errors.New("Windows has multiple equal-cost DNS links; safe system DNS selection is ambiguous")
	}
	s.defaultInterface = choices[0].route.iface
	s.resolvers = []systemDNSRoute{choices[0].route}
	if choices[0].suffix != "" {
		s.search = []string{choices[0].suffix}
	}
	key, e := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters`, registry.QUERY_VALUE)
	if e == nil {
		if list, _, e := key.GetStringValue("SearchList"); e == nil && list != "" {
			s.search = strings.Split(list, ",")
		}
		key.Close()
	} else if !errors.Is(e, registry.ErrNotExist) {
		return s, e
	}
	s.key += fmt.Sprint(s.resolvers, s.search)
	return addSystemNetworkIdentity(s)
}

func checkWindowsDNSPolicies() error {
	// NRPT includes DNSSEC, DirectAccess and per-domain server rules. Refuse the
	// unsupported policy explicitly rather than leaking a query to adapter DNS.
	for _, path := range []string{`SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig`, `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`} {
		k, e := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.READ)
		if errors.Is(e, registry.ErrNotExist) {
			continue
		}
		if e != nil {
			return e
		}
		names, e := k.ReadSubKeyNames(-1)
		k.Close()
		if e != nil {
			return e
		}
		if len(names) > 0 {
			return errors.New("Windows NRPT is configured; DIRECT cannot safely reproduce that policy yet")
		}
	}
	// Inspect configured encryption, not the OS's built-in list of known public
	// providers. Access errors are fatal: they are not evidence that DoH is off.
	for _, path := range []string{`SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters`, `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DohWellKnownServers`, `SOFTWARE\Policies\Microsoft\Windows NT\DNSClient`} {
		if err := checkWindowsEncryptedDNSKey(path, 0); err != nil {
			return err
		}
	}
	return nil
}

func checkWindowsEncryptedDNSKey(path string, depth int) error {
	if depth > 8 {
		return errors.New("Windows DNS settings are too deeply nested")
	}
	k, e := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.READ)
	if errors.Is(e, registry.ErrNotExist) {
		return nil
	}
	if e != nil {
		return e
	}
	defer k.Close()
	values, e := k.ReadValueNames(-1)
	if e != nil {
		return e
	}
	for _, name := range values {
		if strings.EqualFold(name, "DohFlags") || strings.EqualFold(name, "AutoUpgrade") || strings.EqualFold(name, "DoHPolicy") || strings.EqualFold(name, "EnableAutoDoh") {
			value, _, err := k.GetIntegerValue(name)
			if err != nil {
				return err
			}
			if value != 0 {
				return fmt.Errorf("Windows encrypted DNS setting %s is active; refusing plaintext downgrade", name)
			}
		}
	}
	children, e := k.ReadSubKeyNames(-1)
	if e != nil {
		return e
	}
	for _, child := range children {
		if err := checkWindowsEncryptedDNSKey(path+`\`+child, depth+1); err != nil {
			return err
		}
	}
	return nil
}

func systemDNSControl(ifaceName string) (func(string, string, syscall.RawConn) error, error) {
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil, err
	}
	if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
		return nil, fmt.Errorf("unsafe DNS interface %s", ifaceName)
	}
	adapters, err := adapterAddresses()
	if err != nil {
		return nil, err
	}
	var index4, index6 uint32
	for _, adapter := range adapters {
		if windows.UTF16PtrToString(adapter.FriendlyName) == ifaceName {
			index4, index6 = adapter.IfIndex, adapter.Ipv6IfIndex
			break
		}
	}
	return func(network, _ string, raw syscall.RawConn) error {
		index := index4
		if strings.HasSuffix(network, "6") {
			index = index6
		}
		if index == 0 {
			return fmt.Errorf("no %s interface index for %s", network, ifaceName)
		}
		var inner error
		err := raw.Control(func(fd uintptr) {
			if strings.HasSuffix(network, "6") {
				inner = syscall.SetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_IPV6, 31, int(index))
			} else {
				// IP_UNICAST_IF takes the index in network byte order; IPv6 takes host order.
				value := int(bits.ReverseBytes32(index))
				inner = syscall.SetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_IP, 31, value)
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
