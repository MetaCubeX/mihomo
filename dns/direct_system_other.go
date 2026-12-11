//go:build (!darwin && !windows && !linux) || android

package dns

import (
	"context"
	"errors"
	D "github.com/miekg/dns"
	"net"
)

var errDirectSystemPlatform = errors.New("DIRECT system DNS has no safe backend on this operating system")

func readSystemDNSSnapshot(context.Context) (systemDNSSnapshot, error) {
	return systemDNSSnapshot{}, errDirectSystemPlatform
}
func dialSystemDNS(context.Context, string, string, string) (net.Conn, error) {
	return nil, errDirectSystemPlatform
}
func exchangeSystemMDNS(context.Context, *D.Msg, string) (*D.Msg, error) {
	return nil, errDirectSystemPlatform
}
