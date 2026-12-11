//go:build darwin || windows || (linux && !android)

package dns

import (
	"context"
	D "github.com/miekg/dns"
	"net"
	"strings"
	"time"
)

// mDNS uses the system-selected link and port 5353, not a unicast DNS fallback.
// QU requests unicast replies to our ephemeral port, so no shared daemon socket
// or system DNS cache is involved. AAAA records can also be queried over IPv4.
func exchangeSystemMDNS(ctx context.Context, msg *D.Msg, ifaceName string) (*D.Msg, error) {
	control, err := systemDNSControl(ifaceName)
	if err != nil {
		return nil, err
	}
	lc := net.ListenConfig{Control: control}
	conn, err := lc.ListenPacket(ctx, "udp4", "0.0.0.0:0")
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	deadline := time.Now().Add(2 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	query := msg.Copy()
	query.Id = 0
	query.RecursionDesired = false
	query.Question[0].Qclass |= 0x8000
	wire, err := query.Pack()
	if err != nil {
		return nil, err
	}
	if _, err = conn.WriteTo(wire, &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353}); err != nil {
		return nil, err
	}
	buffer := make([]byte, 65535)
	for {
		n, from, err := conn.ReadFrom(buffer)
		if err != nil {
			return nil, err
		}
		if from.(*net.UDPAddr).Port != 5353 {
			continue
		}
		answer := new(D.Msg)
		if answer.Unpack(buffer[:n]) != nil || !answer.Response {
			continue
		}
		for _, rr := range answer.Answer {
			if strings.EqualFold(rr.Header().Name, msg.Question[0].Name) && rr.Header().Rrtype == msg.Question[0].Qtype {
				answer.Id = msg.Id
				answer.Question = msg.Question
				return answer, nil
			}
		}
	}
}
