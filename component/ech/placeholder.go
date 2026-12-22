package ech

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/log"

	"golang.org/x/crypto/cryptobyte"
)

// When DNS cannot be used to get the ECH config, it can be asked of the server itself: a
// placeholder config is offered, with a key nobody has, so that nobody can read the real server
// name. The server rejects it and sends its real config in retry_configs, like for any outdated
// config.
//
// Only Cloudflare is known to support this: the certificate shown with the rejection must be valid
// for the public_name of the placeholder, so that name has to be known beforehand, and Cloudflare
// uses one (cloudflare-ech.com) for all its sites. So it is only done for nodes whose
// configuration gives that name (Config.PublicName). All others depend on DNS.

var (
	// dnsWait is how long a dial waits for DNS, but no more than half of the time it has left.
	// The rest (of 5s usually) is needed for two handshakes.
	dnsWait = 2 * time.Second
	// dnsFailurePeriod is how long dials do not wait for DNS after it failed, if the server has
	// already answered the placeholder. DNS is still queried in the background, and used again as
	// soon as it answers.
	dnsFailurePeriod = time.Minute
)

// dnsState is the state of the DNS queries of a Config.
type dnsState struct {
	failedUntil atomic.Int64 // UnixNano, 0 if the last query succeeded
	querying    atomic.Bool  // in the background, while failedUntil has not passed
}

// source returns the ECHConfigList from the configuration or DNS. If DNS fails and there is a
// PublicName, it returns nil: the placeholder is to be used.
func (cfg *Config) source(ctx context.Context, serverName string) ([]byte, error) {
	if cfg.PublicName == "" {
		return cfg.get(ctx, serverName)
	}
	failing := time.Now().UnixNano() < cfg.dns.failedUntil.Load() && cfg.replacement(serverName, nil) != nil
	if failing && !cfg.dns.querying.CompareAndSwap(false, true) {
		return nil, nil
	}
	type result struct {
		configList []byte
		err        error
	}
	ch := make(chan result, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), resolver.DefaultDNSTimeout)
		defer cancel()
		configList, err := cfg.get(ctx, serverName)
		if err == nil {
			cfg.dns.failedUntil.Store(0)
		}
		if failing {
			cfg.dns.querying.Store(false)
		}
		ch <- result{configList, err}
	}()
	if failing {
		return nil, nil
	}
	wait := dnsWait
	if deadline, ok := ctx.Deadline(); ok {
		if half := time.Until(deadline) / 2; half < wait {
			wait = half
		}
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	var err error
	select {
	case r := <-ch:
		if r.err == nil {
			return r.configList, nil
		}
		err = r.err
	case <-timer.C:
		err = errors.New("timeout")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if cfg.dns.failedUntil.Swap(time.Now().Add(dnsFailurePeriod).UnixNano()) == 0 { // log once until it works again
		log.Warnln("[ECH] %s: no ECH config from DNS (%v), asking the server for it as %s; this only works with Cloudflare",
			serverName, err, cfg.PublicName)
	}
	return nil, nil
}

func (cfg *Config) get(ctx context.Context, serverName string) ([]byte, error) {
	configList, err := cfg.GetEncryptedClientHelloConfigList(ctx, serverName)
	if err == nil && len(configList) == 0 { // would be a handshake without ECH
		err = errors.New("empty ECH config")
	}
	if err == nil && cfg.PublicName != "" { // better ask the server than fail with this one
		_, err = usableConfigs(configList, cfg.BoringSSL)
	}
	if err != nil {
		return nil, fmt.Errorf("resolve ECH config error: %w", err)
	}
	return configList, nil
}

// IsPlaceholder reports whether configList is the placeholder, so that the server rejects it.
func (cfg *Config) IsPlaceholder(configList []byte) bool {
	placeholder, ok := placeholders.Load(cfg.PublicName)
	return ok && bytes.Equal(placeholder.([]byte), configList)
}

var placeholders sync.Map // map[string][]byte, by public name

// placeholderConfigList returns the placeholder with publicName, which is the same until mihomo
// is restarted.
func placeholderConfigList(publicName string) ([]byte, error) {
	if configList, ok := placeholders.Load(publicName); ok {
		return configList.([]byte), nil
	}
	key, err := ecdh.X25519().GenerateKey(rand.Reader) // the private key is thrown away
	if err != nil {
		return nil, err
	}
	var id [1]byte
	if _, err = rand.Read(id[:]); err != nil {
		return nil, err
	}
	builder := cryptobyte.NewBuilder(nil)
	builder.AddUint16LengthPrefixed(func(builder *cryptobyte.Builder) {
		builder.AddBytes(marshalECHConfig(id[0], key.PublicKey().Bytes(), publicName, 0))
	})
	configList, _ := placeholders.LoadOrStore(publicName, builder.BytesOrPanic())
	return configList.([]byte), nil
}
