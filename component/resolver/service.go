package resolver

import (
	"context"

	D "github.com/miekg/dns"
)

var DefaultService Service

type Service interface {
	ServeMsg(ctx context.Context, msg *D.Msg) (*D.Msg, error)
}

// ServeMsg with a dns.Msg, return resolve dns.Msg
func ServeMsg(ctx context.Context, msg *D.Msg) (*D.Msg, error) {
	if server := DefaultService; server != nil {
		return server.ServeMsg(ctx, msg)
	}

	// The internal DNS service is disabled (dns.enable: false), but queries
	// can still reach here, e.g. TUN dns-hijack is on by default and
	// redirects client port-53 traffic regardless of the DNS switch.
	// Forward those queries to the system resolver instead of failing
	// them, matching the documented "system DNS is used" behavior.
	if system := SystemResolver; system != nil {
		return system.ExchangeContext(ctx, msg)
	}

	return nil, ErrIPNotFound
}
