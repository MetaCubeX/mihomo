package ech

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"strings"
	"sync/atomic"

	"github.com/metacubex/mihomo/common/lru"
	"github.com/metacubex/mihomo/component/ech/echparser"

	"github.com/metacubex/hpke"
)

// What servers send in retry_configs is kept in one table:
//
//	server, outdated ECHConfigList -> ECHConfigList that server sent to replace it
//
// The outdated one is the "source": what the configuration or DNS gives. An entry is used for
// as long as the source is the same; when the configuration is changed or DNS gives another
// config, that one is used. A server only ever affects its own entries.

// RetryConfigsStore saves the table, so that it is still used after a restart. mihomo uses its
// cache file (cachefile.CacheFile).
type RetryConfigsStore interface {
	GetECHRetryConfigs(key []byte) []byte
	SetECHRetryConfigs(key []byte, echConfigList []byte)
}

type storeHolder struct {
	RetryConfigsStore
}

var retryConfigsStore atomic.Pointer[storeHolder]

// SetRetryConfigsStore sets where retry_configs are saved. Without a store (nil), they are
// kept in memory only.
func SetRetryConfigsStore(store RetryConfigsStore) {
	if store == nil {
		retryConfigsStore.Store(nil)
		return
	}
	retryConfigsStore.Store(&storeHolder{store})
}

// retryConfigs is the table in memory. An empty value records that nothing is saved either, so
// that the store is not read for each connection.
var retryConfigs = lru.New(lru.WithSize[string, []byte](4096))

func (cfg *Config) retryConfigsKey(serverName string, source []byte) []byte {
	if source == nil { // the placeholder, which stands for its public name
		source = []byte("public-name " + cfg.PublicName)
	}
	hash := sha256.New()
	for _, part := range [][]byte{[]byte("ech server retry_configs"), []byte(cfg.Server), []byte(serverName), source} {
		_ = binary.Write(hash, binary.BigEndian, uint32(len(part)))
		hash.Write(part)
	}
	return hash.Sum(nil)
}

func loadRetryConfigs(key []byte) []byte {
	echConfigList, _ := retryConfigs.GetOrStore(string(key), func() []byte {
		if store := retryConfigsStore.Load(); store != nil {
			return store.GetECHRetryConfigs(key)
		}
		return nil
	})
	return echConfigList
}

// storeRetryConfigs sets an entry, or removes it if echConfigList is empty. It reports whether
// that changed anything.
func storeRetryConfigs(key []byte, echConfigList []byte) bool {
	if bytes.Equal(loadRetryConfigs(key), echConfigList) {
		return false
	}
	retryConfigs.Set(string(key), echConfigList)
	if store := retryConfigsStore.Load(); store != nil {
		store.SetECHRetryConfigs(key, echConfigList)
	}
	return true
}

// usableConfigs parses echConfigList and returns the configs our TLS libraries can use, or an
// error if there is none. With such a list every handshake would fail before anything is sent,
// so that no server could replace it: it must not be kept.
func usableConfigs(echConfigList []byte, boringSSL bool) ([]echparser.ECHConfig, error) {
	configs, err := echparser.ParseECHConfigList(echConfigList)
	if err != nil {
		return nil, err
	}
	var usable []echparser.ECHConfig
	picked := false
	for _, config := range configs {
		aead, ok := pickAEAD(config)
		if !ok {
			continue
		}
		if !picked && aead == exportOnlyAEAD { // the first one is picked, and fails
			break
		}
		picked = true
		if aead != exportOnlyAEAD && (!boringSSL || boringSSLSupports(config)) {
			usable = append(usable, config)
		}
	}
	if len(usable) == 0 {
		return nil, errors.New("no supported ECH config")
	}
	return usable, nil
}

// exportOnlyAEAD is accepted by hpke, but cannot encrypt anything.
const exportOnlyAEAD = 0xffff

// pickAEAD is pickECHConfig of metacubex/tls and metacubex/utls, with the same library. It
// returns the AEAD they use with config, or false if they skip config.
func pickAEAD(config echparser.ECHConfig) (uint16, bool) {
	if !ValidPublicName(string(config.PublicName)) {
		return 0, false
	}
	for _, extension := range config.Extensions {
		if extension.Type&(1<<15) != 0 { // mandatory, and none is supported
			return 0, false
		}
	}
	kem, err := hpke.NewKEM(config.KemID)
	if err != nil {
		return 0, false
	}
	if _, err = kem.NewPublicKey(config.PublicKey); err != nil {
		return 0, false
	}
	for _, suite := range config.SymmetricCipherSuite {
		_, kdfErr := hpke.NewKDF(suite.KDFID)
		_, aeadErr := hpke.NewAEAD(suite.AEADID)
		if kdfErr == nil && aeadErr == nil {
			return suite.AEADID, true
		}
	}
	return 0, false
}

// boringSSLSupports is what BoringSSL requires besides pickAEAD.
func boringSSLSupports(config echparser.ECHConfig) bool {
	labels := strings.Split(string(config.PublicName), ".")
	for _, label := range labels {
		if len(label) > 63 {
			return false
		}
	}
	last := strings.ToLower(labels[len(labels)-1])
	if strings.Trim(last, "0123456789") == "" ||
		strings.HasPrefix(last, "0x") && strings.Trim(last[2:], "0123456789abcdef") == "" { // an IP address
		return false
	}
	if config.KemID != DHKEM_X25519_HKDF_SHA256 {
		return false
	}
	for _, suite := range config.SymmetricCipherSuite {
		if suite.KDFID == hpke.HKDFSHA256().ID() && suite.AEADID >= 1 && suite.AEADID <= 3 { // AES-GCM, ChaCha20-Poly1305
			return true
		}
	}
	return false
}

// ValidPublicName is validDNSName of crypto/tls.
func ValidPublicName(name string) bool {
	labels := strings.Split(name, ".")
	if len(name) > 253 || len(labels) <= 1 {
		return false
	}
	for _, label := range labels {
		if label == "" || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if (r < '0' || r > '9') && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && r != '-' {
				return false
			}
		}
	}
	return true
}
