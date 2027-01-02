package outboundgroup

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"sync"
	"time"

	"github.com/metacubex/mihomo/common/callback"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
)

type FallbackOption struct {
	NonPreemptive    bool `group:"non-preemptive,omitempty"`
	FailureThreshold int  `group:"failure-threshold,omitempty"`
}

type fallbackProxyKey struct {
	name     string
	provider string
}

type Fallback struct {
	*GroupBase
	disableUDP       bool
	testUrl          string
	selected         string
	current          fallbackProxyKey
	selectionMu      sync.Mutex
	nonPreemptive    bool
	failureThreshold uint32
	expectedStatus   string
}

func (f *Fallback) Now() string {
	proxy := f.findAliveProxy(false)
	return proxy.Name()
}

// DialContext implements C.ProxyAdapter
func (f *Fallback) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	proxy := f.findAliveProxy(true)
	c, err := proxy.DialContext(ctx, metadata)
	if err == nil {
		c.AppendToChains(f)
	} else {
		f.onDialFailed(proxy.Type(), err, f.healthCheck)
	}

	if N.NeedHandshake(c) {
		c = callback.NewFirstWriteCallBackConn(c, func(err error) {
			if err == nil {
				f.onDialSuccess()
			} else {
				f.onDialFailed(proxy.Type(), err, f.healthCheck)
			}
		})
	}

	return c, err
}

// ListenPacketContext implements C.ProxyAdapter
func (f *Fallback) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	proxy := f.findAliveProxy(true)
	pc, err := proxy.ListenPacketContext(ctx, metadata)
	if err == nil {
		pc.AppendToChains(f)
	}

	return pc, err
}

// SupportUDP implements C.ProxyAdapter
func (f *Fallback) SupportUDP() bool {
	if f.disableUDP {
		return false
	}

	proxy := f.findAliveProxy(false)
	return proxy.SupportUDP()
}

// IsL3Protocol implements C.ProxyAdapter
func (f *Fallback) IsL3Protocol(metadata *C.Metadata) bool {
	return f.findAliveProxy(false).IsL3Protocol(metadata)
}

// MarshalJSON implements C.ProxyAdapter
func (f *Fallback) MarshalJSON() ([]byte, error) {
	proxies := f.GetProxies(false)
	all := []string{}
	for _, proxy := range proxies {
		all = append(all, proxy.Name())
	}
	f.selectionMu.Lock()
	now := f.findAliveProxyLocked(proxies).Name()
	fixed := f.selected
	f.selectionMu.Unlock()
	return json.Marshal(map[string]any{
		"type":           f.Type().String(),
		"now":            now,
		"all":            all,
		"testUrl":        f.testUrl,
		"expectedStatus": f.expectedStatus,
		"fixed":          fixed,
		"hidden":         f.Hidden(),
		"icon":           f.Icon(),
		"emptyFallback":  f.EmptyFallback().Name(),
	})
}

// Unwrap implements C.ProxyAdapter
func (f *Fallback) Unwrap(metadata *C.Metadata, touch bool) C.Proxy {
	proxy := f.findAliveProxy(touch)
	return proxy
}

func (f *Fallback) findAliveProxy(touch bool) C.Proxy {
	proxies := f.GetProxies(touch)
	f.selectionMu.Lock()
	defer f.selectionMu.Unlock()
	return f.findAliveProxyLocked(proxies)
}

func (f *Fallback) findAliveProxyLocked(proxies []C.Proxy) C.Proxy {
	start := 0
	if f.selected != "" {
		for i, proxy := range proxies {
			if proxy.Name() != f.selected {
				continue
			}
			if proxy.AliveForTestUrl(f.testUrl) {
				return proxy
			}
			f.selected = ""
			start = i + 1
			break
		}
		if f.selected != "" {
			return proxies[0]
		}
	}

	// Non-preemptive groups keep the current proxy while it remains healthy.
	if f.nonPreemptive && f.current.name != "" {
		for _, proxy := range proxies {
			if f.isCurrent(proxy) && f.currentAlive(proxy) {
				return proxy
			}
		}
	}
	// Only the current proxy receives the failure threshold. New choices must be healthy.
	for _, proxy := range proxies[start:] {
		isCurrent := f.isCurrent(proxy)
		var alive bool
		if isCurrent {
			alive = f.currentAlive(proxy)
		} else {
			alive = proxy.AliveForTestUrl(f.testUrl)
		}
		if alive {
			if !isCurrent && (f.nonPreemptive || f.failureThreshold > 1) {
				f.current = fallbackProxyKey{proxy.Name(), proxy.ProxyInfo().ProviderName}
			}
			return proxy
		}
	}
	if f.current.name != "" {
		f.current = fallbackProxyKey{}
	}
	return proxies[0]
}

func (f *Fallback) isCurrent(proxy C.Proxy) bool {
	return f.current.name != "" && proxy.Name() == f.current.name && proxy.ProxyInfo().ProviderName == f.current.provider
}

func (f *Fallback) currentAlive(proxy C.Proxy) bool {
	if f.failureThreshold > 1 {
		if checker, ok := proxy.(interface {
			AliveForTestUrlWithThreshold(string, uint32) bool
		}); ok {
			return checker.AliveForTestUrlWithThreshold(f.testUrl, f.failureThreshold)
		}
	}
	return proxy.AliveForTestUrl(f.testUrl)
}

func (f *Fallback) Set(name string) error {
	var p C.Proxy
	for _, proxy := range f.GetProxies(false) {
		if proxy.Name() == name {
			p = proxy
			break
		}
	}

	if p == nil {
		return errors.New("proxy not exist")
	}

	f.ForceSet(name)
	if !p.AliveForTestUrl(f.testUrl) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond*time.Duration(5000))
		defer cancel()
		expectedStatus, _ := utils.NewUnsignedRanges[uint16](f.expectedStatus)
		_, _ = p.URLTest(ctx, f.testUrl, expectedStatus)
	}

	return nil
}

func (f *Fallback) ForceSet(name string) {
	f.selectionMu.Lock()
	defer f.selectionMu.Unlock()
	f.selected = name
	f.current = fallbackProxyKey{}
}

func (f *Fallback) Providers() []P.ProxyProvider {
	return f.providers
}

func (f *Fallback) Proxies() []C.Proxy {
	return f.GetProxies(false)
}

func NewFallback(option GroupCommonOption, fallbackOption FallbackOption, emptyFallback C.Proxy, providers []P.ProxyProvider) (*Fallback, error) {
	if fallbackOption.FailureThreshold < 0 || uint64(fallbackOption.FailureThreshold) > math.MaxUint32 {
		return nil, errors.New("failure-threshold must be between 0 and 4294967295")
	}
	return &Fallback{
		GroupBase: NewGroupBase(GroupBaseOption{
			Name:           option.Name,
			Type:           C.Fallback,
			Hidden:         option.Hidden,
			Icon:           option.Icon,
			Filter:         option.Filter,
			ExcludeFilter:  option.ExcludeFilter,
			ExcludeType:    option.ExcludeType,
			TestTimeout:    option.TestTimeout,
			MaxFailedTimes: option.MaxFailedTimes,
			EmptyFallback:  emptyFallback,
			Providers:      providers,
		}),
		disableUDP:       option.DisableUDP,
		testUrl:          option.URL,
		expectedStatus:   option.ExpectedStatus,
		nonPreemptive:    fallbackOption.NonPreemptive,
		failureThreshold: uint32(fallbackOption.FailureThreshold),
	}, nil
}
