package outboundgroup

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/metacubex/mihomo/common/callback"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
)

const defaultFallbackUDPCooldown = 30 * time.Second

type udpCooldownEntry struct {
	until    time.Time
	gen      uint64
	inFlight int
}

type FallbackOption struct{}

type Fallback struct {
	*GroupBase
	disableUDP     bool
	testUrl        string
	selectedMux    sync.RWMutex
	selected       string
	expectedStatus string

	udpFailedMux   sync.Mutex
	udpFailedUntil map[string]udpCooldownEntry
	udpSeq         uint64
	udpCooldown    time.Duration
	nowFn          func() time.Time
}

func (f *Fallback) getSelected() string {
	f.selectedMux.RLock()
	selected := f.selected
	f.selectedMux.RUnlock()
	return selected
}

func (f *Fallback) setSelected(name string) {
	f.selectedMux.Lock()
	f.selected = name
	f.selectedMux.Unlock()
}

func (f *Fallback) clearSelectedIfMatch(name string) {
	f.selectedMux.Lock()
	if f.selected == name {
		f.selected = ""
	}
	f.selectedMux.Unlock()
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
	if metadata == nil {
		return nil, errors.New("metadata is nil")
	}

	proxies := f.GetProxies(true)
	if len(proxies) == 0 {
		return nil, errors.New("no proxies available")
	}

	candidates := f.udpCandidates(proxies)
	if len(candidates) == 0 {
		return nil, errors.New("no UDP-capable proxy available")
	}

	ordered := f.orderUDPCandidates(proxies, candidates, f.now())
	cooldown := f.effectiveUDPCooldown()

	var lastErr error
	for i, proxy := range ordered {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		pc, err, stop := f.dialUDPCandidate(ctx, proxy, metadata, len(ordered)-i, cooldown)
		if err == nil {
			return pc, nil
		}
		if stop {
			return nil, err
		}
		lastErr = err
	}

	return nil, lastErr
}

func (f *Fallback) dialUDPCandidate(ctx context.Context, proxy C.Proxy, metadata *C.Metadata, remaining int, cooldown time.Duration) (C.PacketConn, error, bool) {
	attemptMeta := metadata.Clone()

	attemptCtx := ctx
	if deadline, ok := ctx.Deadline(); ok && remaining > 1 {
		attemptDeadline, alive := fallbackAttemptDeadline(time.Now(), deadline, remaining)
		if !alive {
			return nil, context.DeadlineExceeded, true
		}
		var cancel context.CancelFunc
		attemptCtx, cancel = context.WithDeadline(ctx, attemptDeadline)
		defer cancel()
	}

	name := proxy.Name()
	attemptGen := f.beginUDPAttempt(name)
	completed := false
	defer func() {
		if !completed {
			f.finishUDPAttempt(name, attemptGen, false, time.Time{}, true)
		}
	}()

	pc, err := proxy.ListenPacketContext(attemptCtx, attemptMeta)
	if err == nil && pc == nil {
		err = errors.New("proxy returned nil PacketConn")
	}
	if err != nil && pc != nil {
		_ = pc.Close()
		pc = nil
	}

	if err == nil {
		completed = true
		f.finishUDPAttempt(name, attemptGen, true, time.Time{}, false)
		*metadata = *attemptMeta
		pc.AppendToChains(f)
		return pc, nil, false
	}

	if ctxErr := ctx.Err(); ctxErr != nil {
		completed = true
		f.finishUDPAttempt(name, attemptGen, false, time.Time{}, true)
		return nil, ctxErr, true
	}
	completed = true
	f.finishUDPAttempt(name, attemptGen, false, f.now().Add(cooldown), false)
	return nil, err, false
}

func fallbackAttemptDeadline(now, deadline time.Time, remaining int) (time.Time, bool) {
	remainingTime := deadline.Sub(now)
	if remainingTime <= 0 {
		return time.Time{}, false
	}
	if remaining <= 1 {
		return deadline, true
	}
	share := remainingTime / time.Duration(remaining)
	if share <= 0 {
		share = remainingTime
	}
	return now.Add(share), true
}

func (f *Fallback) now() time.Time {
	if f.nowFn != nil {
		return f.nowFn()
	}
	return time.Now()
}

func (f *Fallback) effectiveUDPCooldown() time.Duration {
	if f.udpCooldown > 0 {
		return f.udpCooldown
	}
	return defaultFallbackUDPCooldown
}

func (f *Fallback) beginUDPAttempt(name string) uint64 {
	f.udpFailedMux.Lock()
	if f.udpFailedUntil == nil {
		f.udpFailedUntil = make(map[string]udpCooldownEntry)
	}
	f.udpSeq++
	gen := f.udpSeq
	cur := f.udpFailedUntil[name]
	cur.inFlight++
	f.udpFailedUntil[name] = cur
	f.udpFailedMux.Unlock()
	return gen
}

func (f *Fallback) finishUDPAttempt(name string, gen uint64, succeeded bool, until time.Time, skipUpdate bool) {
	f.udpFailedMux.Lock()
	if f.udpFailedUntil == nil {
		f.udpFailedUntil = make(map[string]udpCooldownEntry)
	}
	cur := f.udpFailedUntil[name]
	if cur.inFlight > 0 {
		cur.inFlight--
	}
	if !skipUpdate && gen >= cur.gen {
		cur.gen = gen
		if succeeded {
			cur.until = time.Time{}
		} else {
			cur.until = until
		}
	}
	f.udpFailedUntil[name] = cur
	f.udpFailedMux.Unlock()
}

func (f *Fallback) udpCandidates(proxies []C.Proxy) []C.Proxy {
	selected := f.getSelected()
	candidates := make([]C.Proxy, 0, len(proxies))
	seen := make(map[string]struct{}, len(proxies))

	appendUnique := func(p C.Proxy) {
		name := p.Name()
		if _, ok := seen[name]; ok {
			return
		}
		seen[name] = struct{}{}
		candidates = append(candidates, p)
	}

	if selected != "" {
		for _, p := range proxies {
			if p.Name() == selected && p.AliveForTestUrl(f.testUrl) && p.SupportUDP() {
				appendUnique(p)
				break
			}
		}
	}

	for _, p := range proxies {
		if p.AliveForTestUrl(f.testUrl) && p.SupportUDP() {
			appendUnique(p)
		}
	}

	if len(candidates) > 0 {
		return candidates
	}

	for _, p := range proxies {
		if p.SupportUDP() {
			appendUnique(p)
		}
	}

	return candidates
}

type coolingCandidate struct {
	proxy C.Proxy
	until time.Time
	index int
}

func (f *Fallback) orderUDPCandidates(allProxies []C.Proxy, candidates []C.Proxy, now time.Time) []C.Proxy {
	active := make(map[string]struct{}, len(allProxies))
	for _, p := range allProxies {
		active[p.Name()] = struct{}{}
	}

	f.udpFailedMux.Lock()
	for name, entry := range f.udpFailedUntil {
		_, stillMember := active[name]
		if !stillMember && entry.inFlight == 0 && !entry.until.After(now) {
			delete(f.udpFailedUntil, name)
		}
	}

	ready := make([]C.Proxy, 0, len(candidates))
	cooling := make([]coolingCandidate, 0)
	for i, p := range candidates {
		if entry, ok := f.udpFailedUntil[p.Name()]; ok && entry.until.After(now) {
			cooling = append(cooling, coolingCandidate{proxy: p, until: entry.until, index: i})
			continue
		}
		ready = append(ready, p)
	}
	f.udpFailedMux.Unlock()

	if len(cooling) == 0 {
		return ready
	}

	slices.SortFunc(cooling, func(a, b coolingCandidate) int {
		if cmp := a.until.Compare(b.until); cmp != 0 {
			return cmp
		}
		return a.index - b.index
	})

	for _, item := range cooling {
		ready = append(ready, item.proxy)
	}
	return ready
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
	all := []string{}
	for _, proxy := range f.GetProxies(false) {
		all = append(all, proxy.Name())
	}
	return json.Marshal(map[string]any{
		"type":           f.Type().String(),
		"now":            f.Now(),
		"all":            all,
		"testUrl":        f.testUrl,
		"expectedStatus": f.expectedStatus,
		"fixed":          f.getSelected(),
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
	selected := f.getSelected()
	for _, proxy := range proxies {
		if len(selected) == 0 {
			if proxy.AliveForTestUrl(f.testUrl) {
				return proxy
			}
		} else {
			if proxy.Name() == selected {
				if proxy.AliveForTestUrl(f.testUrl) {
					return proxy
				} else {
					f.clearSelectedIfMatch(selected)
					selected = ""
				}
			}
		}
	}

	return proxies[0]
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

	f.setSelected(name)
	if !p.AliveForTestUrl(f.testUrl) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond*time.Duration(5000))
		defer cancel()
		expectedStatus, _ := utils.NewUnsignedRanges[uint16](f.expectedStatus)
		_, _ = p.URLTest(ctx, f.testUrl, expectedStatus)
	}

	return nil
}

func (f *Fallback) ForceSet(name string) {
	f.setSelected(name)
}

func (f *Fallback) Providers() []P.ProxyProvider {
	return f.providers
}

func (f *Fallback) Proxies() []C.Proxy {
	return f.GetProxies(false)
}

func NewFallback(option GroupCommonOption, fallbackOption FallbackOption, emptyFallback C.Proxy, providers []P.ProxyProvider) (*Fallback, error) {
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
		disableUDP:     option.DisableUDP,
		testUrl:        option.URL,
		expectedStatus: option.ExpectedStatus,
		udpFailedUntil: make(map[string]udpCooldownEntry),
		udpCooldown:    defaultFallbackUDPCooldown,
		nowFn:          time.Now,
	}, nil
}
