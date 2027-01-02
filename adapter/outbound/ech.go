package outbound

import (
	"context"
	"encoding/base64"
	"fmt"

	"github.com/metacubex/mihomo/component/ech"
	"github.com/metacubex/mihomo/component/resolver"
)

type ECHOptions struct {
	Enable bool   `proxy:"enable,omitempty" obfs:"enable,omitempty"`
	Config string `proxy:"config,omitempty" obfs:"config,omitempty"`

	QueryServerName string `proxy:"query-server-name,omitempty" obfs:"query-server-name,omitempty"`
	PublicName      string `proxy:"public-name,omitempty" obfs:"public-name,omitempty"`
}

// Parse returns the ECH config of a node, whose server is at addr.
func (o ECHOptions) Parse(addr string) (*ech.Config, error) {
	if !o.Enable {
		return nil, nil
	}
	echConfig := &ech.Config{Server: addr}
	if o.Config != "" {
		list, err := base64.StdEncoding.DecodeString(o.Config)
		if err != nil {
			return nil, fmt.Errorf("base64 decode ech config string failed: %v", err)
		}
		echConfig.GetEncryptedClientHelloConfigList = func(ctx context.Context, serverName string) ([]byte, error) {
			return list, nil
		}
	} else {
		if o.PublicName != "" && !ech.ValidPublicName(o.PublicName) {
			return nil, fmt.Errorf("invalid ech public-name: %s", o.PublicName)
		}
		echConfig.PublicName = o.PublicName
		echConfig.GetEncryptedClientHelloConfigList = func(ctx context.Context, serverName string) ([]byte, error) {
			if o.QueryServerName != "" { // overrides the domain name used for ECH HTTPS record queries
				serverName = o.QueryServerName
			}
			return resolver.ResolveECHWithResolver(ctx, serverName, resolver.ProxyServerHostResolver)
		}
	}
	return echConfig, nil
}
