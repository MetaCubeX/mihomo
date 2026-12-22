package ech

import (
	"context"
	"sync"

	"github.com/metacubex/mihomo/common/lru"
	tlsC "github.com/metacubex/mihomo/component/tls"
	"github.com/metacubex/tls"
)

type Config struct {
	GetEncryptedClientHelloConfigList func(ctx context.Context, serverName string) ([]byte, error)

	// Server identifies the server, by its address: what it sends in retry_configs is only used
	// for this server. A node that trusts other certificates than the rest must not have the same.
	Server string
	// PublicName, if set, is the public_name of a placeholder used to ask the server for its config
	// when GetEncryptedClientHelloConfigList fails, i.e. the DNS query (see placeholder.go).
	PublicName string
	// BoringSSL is set for naive, whose TLS stack supports fewer ECH configs than the others.
	BoringSSL bool

	dns dnsState
	// source each config was last used for, nil for the placeholder
	sources     *lru.LruCache[usedConfig, []byte]
	sourcesOnce sync.Once
}

type usedConfig struct {
	serverName string
	configList string
}

// echConfigList returns the ECHConfigList to use for serverName: the one from the configuration
// or DNS, unless the server has replaced that one.
func (cfg *Config) echConfigList(ctx context.Context, serverName string) ([]byte, error) {
	source, err := cfg.source(ctx, serverName)
	if err != nil {
		return nil, err
	}
	configList := cfg.replacement(serverName, source)
	if configList == nil {
		configList = source
	}
	if configList == nil {
		if configList, err = placeholderConfigList(cfg.PublicName); err != nil {
			return nil, err
		}
	}
	cfg.usedSources().Set(usedConfig{serverName, string(configList)}, source)
	return configList, nil
}

func (cfg *Config) usedSources() *lru.LruCache[usedConfig, []byte] {
	cfg.sourcesOnce.Do(func() { cfg.sources = lru.New(lru.WithSize[usedConfig, []byte](32)) })
	return cfg.sources
}

// replacement returns what the server sent to replace source, or nil.
func (cfg *Config) replacement(serverName string, source []byte) []byte {
	configList := loadRetryConfigs(cfg.retryConfigsKey(serverName, source))
	if len(configList) == 0 {
		return nil
	}
	if _, err := usableConfigs(configList, cfg.BoringSSL); err != nil { // a damaged file
		return nil
	}
	return configList
}

// ResolveConfigList returns the ECHConfigList to use for serverName, for clients that set up
// ECH on their own (naive): the one learned from retry_configs first, like ClientHandle.
func (cfg *Config) ResolveConfigList(ctx context.Context, serverName string) ([]byte, error) {
	return cfg.echConfigList(ctx, serverName)
}

// ClientHandle prepares tlsConfig for ECH.
// The error of the handshake that uses tlsConfig must be passed to HandleHandshakeError
// (or HandleQUICDial for QUIC), so that retry_configs sent by the server are picked up.
func (cfg *Config) ClientHandle(ctx context.Context, tlsConfig *tls.Config) (err error) {
	if cfg == nil {
		return nil
	}
	echConfigList, err := cfg.echConfigList(ctx, tlsConfig.ServerName)
	if err != nil {
		return err
	}

	tlsConfig.EncryptedClientHelloConfigList = echConfigList
	if tlsConfig.MinVersion != 0 && tlsConfig.MinVersion < tls.VersionTLS13 {
		tlsConfig.MinVersion = tls.VersionTLS13
	}
	if tlsConfig.MaxVersion != 0 && tlsConfig.MaxVersion < tls.VersionTLS13 {
		tlsConfig.MaxVersion = tls.VersionTLS13
	}
	return nil
}

// ClientHandleUTLS prepares tlsConfig for ECH.
// The error of the handshake that uses tlsConfig must be passed to HandleHandshakeErrorUTLS,
// so that retry_configs sent by the server are picked up.
func (cfg *Config) ClientHandleUTLS(ctx context.Context, tlsConfig *tlsC.Config) (err error) {
	if cfg == nil {
		return nil
	}
	echConfigList, err := cfg.echConfigList(ctx, tlsConfig.ServerName)
	if err != nil {
		return err
	}

	tlsConfig.EncryptedClientHelloConfigList = echConfigList
	tlsConfig.EncryptedClientHelloRejectionVerify = utlsRejectionVerify(tlsConfig)
	if tlsConfig.MinVersion != 0 && tlsConfig.MinVersion < tlsC.VersionTLS13 {
		tlsConfig.MinVersion = tlsC.VersionTLS13
	}
	if tlsConfig.MaxVersion != 0 && tlsConfig.MaxVersion < tlsC.VersionTLS13 {
		tlsConfig.MaxVersion = tlsC.VersionTLS13
	}
	return nil
}
