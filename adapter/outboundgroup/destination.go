package outboundgroup

import (
	"context"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/common/lru"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/component/ca"
	C "github.com/metacubex/mihomo/constant"

	M "github.com/metacubex/sing/common/metadata"
	"github.com/metacubex/tls"
)

const (
	destinationTimeout = time.Second
	destinationTTL     = 10 * 60
	destinationLimit   = 1024
)

type destinationKey struct {
	host string
	port uint16
}

type destinationFallback struct {
	proxies   [2]C.Proxy
	preferred *lru.LruCache[destinationKey, string]
	races     chan struct{}
	tlsProbe  bool
}

func newDestinationFallback(proxies [2]C.Proxy) *destinationFallback {
	return &destinationFallback{
		proxies:   proxies,
		preferred: lru.New(lru.WithSize[destinationKey, string](destinationLimit), lru.WithAge[destinationKey, string](destinationTTL)),
		races:     make(chan struct{}, 8),
	}
}

func destinationNeedsProbe(kind C.AdapterType) bool {
	return kind == C.Hysteria2 || kind == C.Vless || kind == C.Vmess
}

func destinationCandidates(proxies []C.Proxy, tlsProbe bool) bool {
	if len(proxies) != 2 || proxies[0].Name() == proxies[1].Name() {
		return false
	}
	for _, proxy := range proxies {
		kind := proxy.Type()
		switch kind {
		case C.Direct:
			// A TLS probe exposes the destination to every candidate. Never
			// add a direct path to the extended proxy-only mode.
			if tlsProbe {
				return false
			}
		case C.Http, C.Socks5:
		case C.Hysteria2, C.Vless, C.Vmess:
			if !tlsProbe {
				return false
			}
		default:
			return false
		}
		info := proxy.ProxyInfo()
		if kind == C.Vless || kind == C.Vmess {
			switch info.ProbeNetwork {
			case "", "tcp", "ws":
			default:
				return false
			}
		}
		if info.DialerProxy != "" || info.TFO || info.SMUX {
			return false
		}
	}
	return true
}

// DialDestination is used for top-level TCP MATCH traffic. A nil result asks
// the caller to use the ordinary group dial path.
func (f *Fallback) DialDestination(ctx context.Context, metadata *C.Metadata) C.Conn {
	state := f.destination
	if state == nil || f.selected.Load() != "" || metadata.NetWork != C.TCP || metadata.Host == "" {
		return nil
	}
	host := strings.ToLower(strings.TrimSuffix(metadata.Host, "."))
	if host == "" || len(host) > 253 || metadata.DstPort == 0 {
		return nil
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return nil
	}
	if state.tlsProbe && (metadata.DstPort != 443 || !strings.Contains(host, ".") || !M.IsDomainName(host)) {
		return nil
	}
	key := destinationKey{host: host, port: metadata.DstPort}
	proxies := state.proxies
	f.Touch()

	ctx, cancel := context.WithTimeout(ctx, destinationTimeout)
	defer cancel()
	preferred, known := state.preferred.Get(key)
	var conn C.Conn
	var winner string
	if known {
		// Keep a working preference until it expires. A failed dial can be
		// corrected immediately with the other candidate if time remains.
		if proxies[1].Name() == preferred {
			proxies[0], proxies[1] = proxies[1], proxies[0]
		}
		for _, proxy := range proxies {
			if ctx.Err() != nil || f.selected.Load() != "" || (state.tlsProbe && proxy.Name() != preferred) {
				break
			}
			conn = dialDestination(ctx, proxy, metadata.Clone())
			if conn != nil {
				winner = proxy.Name()
				break
			}
		}
	}
	if conn == nil && (!known || state.tlsProbe) && f.selected.Load() == "" && ctx.Err() == nil {
		conn, winner = state.race(ctx, proxies, metadata)
		if conn != nil && state.tlsProbe {
			// The probe has its own TLS session. Client traffic uses a new
			// connection through the selected proxy.
			_ = conn.Close()
			conn = nil
			for _, proxy := range proxies {
				if proxy.Name() == winner && ctx.Err() == nil && f.selected.Load() == "" {
					conn = dialDestination(ctx, proxy, metadata.Clone())
					break
				}
			}
			if conn == nil {
				winner = ""
			}
		}
	}
	if f.selected.Load() != "" {
		if conn != nil {
			_ = conn.Close()
		}
		return nil
	}
	if conn != nil && ctx.Err() != nil {
		_ = conn.Close()
		return nil
	}
	if known && preferred != winner {
		state.preferred.Compute(key, func(current string, loaded bool) (string, bool) {
			if loaded && current != preferred {
				return current, false
			}
			return winner, winner == ""
		})
	} else if !known && winner != "" {
		state.preferred.GetOrStore(key, func() string { return winner })
	}
	if conn != nil {
		conn.AppendToChains(f)
	}
	return conn
}

func prepareDestinationStream(ctx context.Context, conn C.Conn) (err error) {
	if !N.NeedHandshake(conn) {
		return nil
	}
	done := N.SetupContextForConn(ctx, conn)
	defer done(&err)
	// Flush a deferred proxy request header, never client/application data.
	_, err = conn.Write(nil)
	if err == nil && N.NeedHandshake(conn) {
		return C.ErrNotSupport
	}
	return err
}

func dialDestination(ctx context.Context, proxy C.Proxy, metadata *C.Metadata) C.Conn {
	conn, err := proxy.DialContext(ctx, metadata)
	if conn != nil && err == nil && destinationNeedsProbe(proxy.Type()) {
		err = prepareDestinationStream(ctx, conn)
	}
	if conn != nil && (err != nil || N.NeedHandshake(conn) || ctx.Err() != nil) {
		_ = conn.Close()
		return nil
	}
	return conn
}

func (d *destinationFallback) race(ctx context.Context, proxies [2]C.Proxy, metadata *C.Metadata) (C.Conn, string) {
	select {
	case d.races <- struct{}{}:
	default:
		return nil, ""
	}
	type result struct {
		conn C.Conn
		name string
	}
	// An unbuffered send transfers ownership only to an active receiver.
	// Every other successful dial closes its own connection on cancellation.
	results := make(chan result)
	var pending atomic.Int32
	pending.Store(int32(len(proxies)))
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	for _, proxy := range proxies {
		go func(proxy C.Proxy, metadata *C.Metadata) {
			defer func() {
				if pending.Add(-1) == 0 {
					<-d.races
				}
			}()
			conn := dialDestination(ctx, proxy, metadata)
			if conn != nil && d.tlsProbe {
				tlsConfig, err := ca.GetTLSConfig(ca.Option{TLSConfig: &tls.Config{ServerName: strings.TrimSuffix(metadata.Host, ".")}})
				if err != nil || tls.Client(conn, tlsConfig).HandshakeContext(ctx) != nil {
					_ = conn.Close()
					conn = nil
				}
			}
			select {
			case results <- result{conn, proxy.Name()}:
			case <-ctx.Done():
				if conn != nil {
					_ = conn.Close()
				}
			}
		}(proxy, metadata.Clone())
	}
	for range proxies {
		select {
		case result := <-results:
			if result.conn != nil {
				return result.conn, result.name
			}
		case <-ctx.Done():
			return nil, ""
		}
	}
	return nil, ""
}
