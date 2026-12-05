package dns

import (
	"fmt"
	"net"
	"net/netip"
)

func addSystemNetworkIdentity(s systemDNSSnapshot) (systemDNSSnapshot, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return s, err
	}
	for _, iface := range interfaces {
		addresses, err := iface.Addrs()
		if err != nil {
			return s, err
		}
		s.key += fmt.Sprint(iface.Index, iface.Name, iface.Flags, addresses)
		for _, address := range addresses {
			if p, e := netip.ParsePrefix(address.String()); e == nil {
				s.localAddresses = append(s.localAddresses, p.Addr())
			}
		}
	}
	return s, nil
}
