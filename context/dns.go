package context

import (
	"context"
	"net/netip"

	"github.com/metacubex/mihomo/common/utils"

	"github.com/gofrs/uuid/v5"
)

const (
	DNSTypeHost   = "host"
	DNSTypeFakeIP = "fakeip"
	DNSTypeRaw    = "raw"
)

type dnsSrcIPKey struct{}

func WithDNSSrcIP(ctx context.Context, ip netip.Addr) context.Context {
	if !ip.IsValid() {
		return ctx
	}
	return context.WithValue(ctx, dnsSrcIPKey{}, ip.Unmap())
}

func DNSSrcIPFromContext(ctx context.Context) netip.Addr {
	if ctx == nil {
		return netip.Addr{}
	}
	if ip, ok := ctx.Value(dnsSrcIPKey{}).(netip.Addr); ok {
		return ip
	}
	return netip.Addr{}
}

type DNSContext struct {
	context.Context

	id    uuid.UUID
	tp    string
	srcIP netip.Addr
}

func NewDNSContext(ctx context.Context) *DNSContext {
	return &DNSContext{
		Context: ctx,

		id:    utils.NewUUIDV4(),
		srcIP: DNSSrcIPFromContext(ctx),
	}
}

// ID implement C.PlainContext ID
func (c *DNSContext) ID() uuid.UUID {
	return c.id
}

// SetType set type of response
func (c *DNSContext) SetType(tp string) {
	c.tp = tp
}

// Type return type of response
func (c *DNSContext) Type() string {
	return c.tp
}

// SrcIP returns the client source IP associated with this DNS query, if known.
func (c *DNSContext) SrcIP() netip.Addr {
	return c.srcIP
}
