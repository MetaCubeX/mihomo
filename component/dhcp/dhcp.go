package dhcp

import (
	"context"
	"errors"
	"net"
	"net/netip"

	"github.com/metacubex/mihomo/component/iface"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/insomniacslk/dhcp/iana"
)

var (
	ErrNotResponding = errors.New("DHCP not responding")
	ErrNotFound      = errors.New("DNS option not found")
)

// clientIdentifier builds a DHCP Client Identifier option (RFC 2132 section 9.14)
// using the hardware type followed by the interface's MAC address. Some DHCP
// servers drop Discover messages that do not carry this option.
func clientIdentifier(hwAddr net.HardwareAddr) dhcpv4.Modifier {
	if len(hwAddr) == 0 {
		return func(*dhcpv4.DHCPv4) {}
	}
	ident := make([]byte, 0, 1+len(hwAddr))
	ident = append(ident, byte(iana.HWTypeEthernet))
	ident = append(ident, hwAddr...)
	return dhcpv4.WithOption(dhcpv4.OptClientIdentifier(ident))
}

func ResolveDNSFromDHCP(context context.Context, ifaceName string) ([]netip.Addr, error) {
	conn, err := ListenDHCPClient(context, ifaceName)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = conn.Close()
	}()

	result := make(chan []netip.Addr, 1)

	ifaceObj, err := iface.ResolveInterface(ifaceName)
	if err != nil {
		return nil, err
	}

	discovery, err := dhcpv4.NewDiscovery(ifaceObj.HardwareAddr, dhcpv4.WithBroadcast(true), dhcpv4.WithRequestedOptions(dhcpv4.OptionDomainNameServer), clientIdentifier(ifaceObj.HardwareAddr))
	if err != nil {
		return nil, err
	}

	go receiveOffer(conn, discovery.TransactionID, result)

	_, err = conn.WriteTo(discovery.ToBytes(), &net.UDPAddr{IP: net.IPv4bcast, Port: 67})
	if err != nil {
		return nil, err
	}

	select {
	case r, ok := <-result:
		if !ok {
			return nil, ErrNotFound
		}
		return r, nil
	case <-context.Done():
		return nil, ErrNotResponding
	}
}

func receiveOffer(conn net.PacketConn, id dhcpv4.TransactionID, result chan<- []netip.Addr) {
	defer close(result)

	buf := make([]byte, dhcpv4.MaxMessageSize)

	for {
		n, _, err := conn.ReadFrom(buf)
		if err != nil {
			return
		}

		pkt, err := dhcpv4.FromBytes(buf[:n])
		if err != nil {
			continue
		}

		if pkt.MessageType() != dhcpv4.MessageTypeOffer {
			continue
		}

		if pkt.TransactionID != id {
			continue
		}

		dns := pkt.DNS()
		l := len(dns)
		if l == 0 {
			return
		}

		results := make([]netip.Addr, 0, len(dns))
		for _, ip := range dns {
			if addr, ok := netip.AddrFromSlice(ip); ok {
				results = append(results, addr.Unmap())
			}
		}

		result <- results

		return
	}
}
