package tunnel

import (
	"net/netip"
	"runtime"

	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
)

type tunDirectRoute interface {
	Name() string
	IPv6RouteUnavailable(netip.Addr) bool
}

func (t tunnel) RejectTCPConnection(metadata *C.Metadata) bool {
	if runtime.GOOS != "darwin" || metadata.Type != C.TUN || metadata.NetWork != C.TCP || !isHandle(metadata.Type) {
		return false
	}
	fixMetadata(metadata)
	dst := metadata.DstIP
	if metadata.Host != "" || !dst.Is6() || !dst.IsGlobalUnicast() || dst.IsPrivate() || resolver.IsFakeIP(dst) {
		return false
	}
	if needLookupIP(metadata) {
		if _, mapped := resolver.FindHostByIP(dst); mapped {
			return false
		}
	}

	configMux.RLock()
	direct := preMatchTUNDirect(metadata)
	configMux.RUnlock()
	if direct == nil || !direct.IPv6RouteUnavailable(dst) {
		return false
	}
	log.Debugln("[TUN] Reject TCP SYN %s --> %s: no usable IPv6 source for %s", metadata.SourceAddress(), metadata.RemoteAddress(), direct.Name())
	return true
}

// The caller holds configMux. A proxy selection that needs stream data, DNS,
// process metadata or dynamic group state is left to normal TCP routing.
func preMatchTUNDirect(metadata *C.Metadata) tunDirectRoute {
	var sniffHost bool
	if sniffingEnable {
		var overrideDestination bool
		sniffHost, overrideDestination = snifferDispatcher.TCPRouteImpact(metadata)
		if overrideDestination {
			return nil
		}
	}
	if metadata.SpecialProxy != "" {
		return directAdapter(proxies[metadata.SpecialProxy])
	}
	switch Mode() {
	case Direct:
		return directAdapter(proxies["DIRECT"])
	case Rule:
		return matchTUNDirect(metadata, sniffHost, getRules(metadata), proxies)
	default:
		return nil
	}
}

func matchTUNDirect(metadata *C.Metadata, sniffHost bool, rules []C.Rule, proxies map[string]C.Proxy) tunDirectRoute {
	var possible tunDirectRoute
	for _, rule := range rules {
		if wrapper, ok := rule.(C.RuleWrapper); ok {
			if wrapper.IsDisabled() {
				continue
			}
			rule = wrapper.Unwrap()
		}
		switch rule.RuleType() {
		case C.Domain, C.DomainSuffix, C.DomainKeyword, C.DomainRegex, C.DomainWildcard, C.GEOSITE:
			if sniffHost {
				// A later literal-IP match is conclusive only when earlier domain
				// rules could select the same direct adapter after sniffing.
				direct := directAdapter(proxies[rule.Adapter()])
				if direct == nil || possible != nil && possible != direct {
					return nil
				}
				possible = direct
				continue
			}
		case C.GEOIP, C.IPCIDR, C.IPASN, C.IPSuffix, C.SrcGEOIP, C.SrcIPCIDR, C.SrcIPASN, C.SrcIPSuffix,
			C.DstPort, C.SrcPort, C.Network, C.InType, C.InName, C.MATCH:
		default:
			return nil
		}
		if matched, name := rule.Match(metadata, C.RuleMatchHelper{}); matched {
			direct := directAdapter(proxies[name])
			if possible == nil || possible == direct {
				return direct
			}
			return nil
		}
	}
	return nil
}

func directAdapter(proxy C.Proxy) tunDirectRoute {
	if proxy == nil || proxy.Type() != C.Direct {
		return nil
	}
	direct, _ := proxy.Adapter().(tunDirectRoute)
	return direct
}
