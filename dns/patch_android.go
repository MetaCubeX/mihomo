//go:build android && cmfa

package dns

import (
	"context"
	"net"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/tunnel/statistic"

	M "github.com/metacubex/sing/common/metadata"
)

var systemResolver []dnsClient

func FlushCacheWithDefaultResolver() {
	resolver.ClearCache()
	resolver.ResetConnection()
	for _, s := range []time.Duration{1, 3, 7, 15, 31} { // Android may switch later than CMFA reports it
		time.AfterFunc(s*time.Second, closeStaleConnections)
	}
}

// closeStaleConnections closes TCP connections if a new one would get a different local address.
// Connections inside a tunnel like WireGuard have no system socket of their own and stay open.
func closeStaleConnections() {
	statistic.DefaultManager.Range(func(c statistic.Tracker) bool {
		if conn, ok := N.FindUpstream[*net.TCPConn](c, nil); ok {
			// connecting a UDP socket sends nothing, it only makes the system choose a local address
			probe, err := dialer.DialContext(context.Background(), "udp", conn.RemoteAddr().String())
			if err == nil {
				defer probe.Close()
			}
			if err != nil || M.AddrFromNet(probe.LocalAddr()) != M.AddrFromNet(conn.LocalAddr()) {
				_ = c.Close()
			}
		}
		return true
	})
}

func UpdateSystemDNS(addr []string) {
	if len(addr) == 0 {
		systemResolver = nil
	}

	ns := make([]NameServer, 0, len(addr))
	for _, d := range addr {
		ns = append(ns, NameServer{Addr: d})
	}

	systemResolver = transform(ns, nil)
}

func (c *systemClient) getDnsClients() ([]dnsClient, error) {
	return systemResolver, nil
}

func (c *systemClient) ResetConnection() {
	for _, r := range systemResolver {
		r.ResetConnection()
	}
}
