package ech

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/tls"
	utls "github.com/metacubex/utls"
	"golang.org/x/crypto/cryptobyte"
)

func (s *memoryStore) writes() int32 { return s.sets.Load() }

func useStore(t *testing.T) *memoryStore {
	store := &memoryStore{data: map[string][]byte{}}
	SetRetryConfigsStore(store)
	forgetRetryConfigs()
	t.Cleanup(func() { SetRetryConfigsStore(nil); forgetRetryConfigs() })
	return store
}

func setDNSTimes(t *testing.T, wait, failure time.Duration) {
	previousWait, previousFailure := dnsWait, dnsFailurePeriod
	dnsWait, dnsFailurePeriod = wait, failure
	t.Cleanup(func() { dnsWait, dnsFailurePeriod = previousWait, previousFailure })
}

func reject(cfg *Config, serverName string, used, received []byte) error {
	return cfg.HandleHandshakeError(&tls.Config{ServerName: serverName, EncryptedClientHelloConfigList: used},
		&tls.ECHRejectionError{RetryConfigList: received})
}

func use(t *testing.T, cfg *Config, serverName string) []byte {
	t.Helper()
	tlsConfig := &tls.Config{ServerName: serverName}
	if err := cfg.ClientHandle(context.Background(), tlsConfig); err != nil {
		t.Fatal(err)
	}
	return tlsConfig.EncryptedClientHelloConfigList
}

// DNS cannot be used and the configuration has no ECH config: it is asked of the server. The
// first connection already works, and later ones (also after a restart) are not rejected.
func TestECHWithoutDNS(t *testing.T) {
	for name, query := range map[string]func(ctx context.Context) ([]byte, error){
		"timeout": func(ctx context.Context) ([]byte, error) { <-ctx.Done(); return nil, ctx.Err() },
		"error":   func(ctx context.Context) ([]byte, error) { return nil, errors.New("refused") },
		"empty":   func(ctx context.Context) ([]byte, error) { return nil, nil },
		"garbage": func(ctx context.Context) ([]byte, error) { return []byte("garbage"), nil },
	} {
		query := query
		for _, client := range testClients {
			client := client
			t.Run(name+"/"+client.name, func(t *testing.T) {
				useStore(t)
				setDNSTimes(t, 50*time.Millisecond, time.Minute)
				ca := newTestCA(t)
				key, _ := newTestECHKey(t, 0x35, true)
				server := startTestServer(t, testServerOptions{
					echKeys:    func() []utls.EncryptedClientHelloKey { return []utls.EncryptedClientHelloKey{key} },
					publicCert: ca.issue(t, testPublicName),
					innerCert:  ca.issue(t, testInnerName),
				})
				connect := func(cfg *Config, want int) {
					t.Helper()
					dials := 0
					_, err := RetryOnRejection(context.Background(), func() (any, error) {
						dials++
						return nil, client.client(t, cfg, server.addr, ca.pool)
					})
					if err != nil || dials != want {
						t.Fatalf("%d dials, want %d, %v", dials, want, err)
					}
				}
				newNode := func(publicName string) *Config {
					return &Config{Server: server.addr, PublicName: publicName,
						GetEncryptedClientHelloConfigList: func(ctx context.Context, _ string) ([]byte, error) { return query(ctx) }}
				}
				node := newNode(testPublicName)
				connect(node, 2)
				started := time.Now()
				connect(node, 1)
				if time.Since(started) > 40*time.Millisecond+time.Second {
					t.Fatal("still waiting for DNS")
				}
				forgetRetryConfigs()
				connect(newNode(testPublicName), 1)

				// not Cloudflare, nor a server with the given public name: fails, and nobody
				// gets to see the server name
				forgetRetryConfigs()
				seen := server.innerNames.Load()
				other := newNode("other.example.net")
				other.Server = "other"
				if err := client.client(t, other, server.addr, ca.pool); err == nil || IsRetryConfigsUpdated(err) {
					t.Fatalf("other public name: %v", err)
				}
				if server.innerNames.Load() != seen {
					t.Fatal("server name revealed")
				}
			})
		}
	}
}

// Dials wait for a slow DNS only once in a while, and use it again when it answers.
func TestECHDNSRecovers(t *testing.T) {
	useStore(t)
	setDNSTimes(t, 200*time.Millisecond, time.Minute)
	_, dnsList := newTestECHKey(t, 0x29, true)
	var working atomic.Bool
	cfg := &Config{PublicName: testPublicName, GetEncryptedClientHelloConfigList: func(ctx context.Context, _ string) ([]byte, error) {
		if !working.Load() {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return dnsList, nil
	}}
	placeholder := use(t, cfg, testInnerName)
	if _, err := usableConfigs(placeholder, true); err != nil || bytes.Equal(placeholder, dnsList) {
		t.Fatalf("no placeholder: %v", err)
	}
	// the server has not answered the placeholder yet, so it may not support it: wait for DNS
	started := time.Now()
	if use(t, cfg, testInnerName); time.Since(started) < 150*time.Millisecond {
		t.Fatal("DNS given up for a server that may not support the placeholder")
	}
	// a dial with little time left still gets to the placeholder
	short, cancelShort := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancelShort()
	if list, err := cfg.echConfigList(short, testInnerName); err != nil || !bytes.Equal(list, placeholder) || short.Err() != nil {
		t.Fatalf("short dial: %v", err)
	}
	_, learned := newTestECHKey(t, 0x30, true)
	if err := reject(cfg, testInnerName, placeholder, learned); !IsRetryConfigsUpdated(err) {
		t.Fatal(err)
	}
	started = time.Now()
	for i := 0; i < 20; i++ {
		if !bytes.Equal(use(t, cfg, testInnerName), learned) {
			t.Fatal("config from the server not used")
		}
	}
	if time.Since(started) > 150*time.Millisecond {
		t.Fatal("every dial waits for DNS")
	}
	// the query in the background holds until its timeout: let a new one start
	cfg.dns.querying.Store(false)
	working.Store(true)
	for deadline := time.Now().Add(5 * time.Second); !bytes.Equal(use(t, cfg, testInnerName), dnsList); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("DNS not used again")
		}
	}
	// and a dial that is canceled fails
	working.Store(false)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := cfg.ClientHandle(ctx, &tls.Config{ServerName: testInnerName}); err == nil {
		t.Fatal("canceled dial goes on")
	}
}

// A working ECH config is used as is: DNS is asked each time, the file read once, not written.
func TestECHUsualPath(t *testing.T) {
	store := useStore(t)
	_, list := newTestECHKey(t, 0x29, true)
	queries := atomic.Int32{}
	cfg := &Config{PublicName: testPublicName, GetEncryptedClientHelloConfigList: func(context.Context, string) ([]byte, error) {
		queries.Add(1)
		return list, nil
	}}
	for i := 0; i < 5; i++ {
		if !bytes.Equal(use(t, cfg, testInnerName), list) {
			t.Fatal("the DNS config was not used")
		}
	}
	if queries.Load() != 5 || store.gets.Load() != 1 || store.writes() != 0 {
		t.Fatalf("%d queries, %d reads, %d writes", queries.Load(), store.gets.Load(), store.writes())
	}
	// written in the configuration: a DNS failure does not matter, an error is an error
	if _, err := (&Config{GetEncryptedClientHelloConfigList: func(context.Context, string) ([]byte, error) {
		return nil, nil
	}}).echConfigList(context.Background(), testInnerName); err == nil {
		t.Fatal("handshake without ECH")
	}
}

// Entries are for one server (address and name) and one source.
func TestECHEntriesSeparate(t *testing.T) {
	useStore(t)
	_, listA := newTestECHKey(t, 0x29, true)
	_, listB := newTestECHKey(t, 0x30, true)
	_, listC := newTestECHKey(t, 0x31, true)
	node := func(server string, list []byte) *Config {
		cfg := staticConfig(list)
		cfg.Server = server
		return cfg
	}
	one := node("1.1.1.1:443", listA)
	use(t, one, "a.example.com")
	if err := reject(one, "a.example.com", listA, listB); !IsRetryConfigsUpdated(err) {
		t.Fatal(err)
	}
	for _, test := range []struct {
		cfg  *Config
		name string
		want []byte
	}{
		{one, "a.example.com", listB},
		{node("1.1.1.1:443", listA), "a.example.com", listB}, // the subscription is updated
		{one, "b.example.com", listA},
		{node("1.1.1.2:443", listA), "a.example.com", listA},
		{node("1.1.1.1:443", listC), "a.example.com", listC}, // the configuration is changed
	} {
		if !bytes.Equal(use(t, test.cfg, test.name), test.want) {
			t.Fatalf("%s %s: wrong config", test.cfg.Server, test.name)
		}
	}
}

func listWith(t *testing.T, kem uint16, publicKey []byte, kdf, aead uint16, publicName string, extension uint16) []byte {
	builder := cryptobyte.NewBuilder(nil)
	builder.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16(extensionEncryptedClientHello)
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint8(1)
			b.AddUint16(kem)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(publicKey) })
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint16(kdf); b.AddUint16(aead) })
			b.AddUint8(0)
			b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte(publicName)) })
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				if extension != 0 {
					b.AddUint16(extension)
					b.AddUint16(0)
				}
			})
		})
	})
	return builder.BytesOrPanic()
}

// join returns one list with the configs of all lists.
func join(lists ...[]byte) []byte {
	joined := []byte{0, 0}
	for _, list := range lists {
		joined = append(joined, list[2:]...)
	}
	binary.BigEndian.PutUint16(joined, uint16(len(joined)-2))
	return joined
}

// Only retry_configs that the TLS libraries can use are kept: exactly those with which a
// handshake gets as far as sending something.
func TestECHUsableRetryConfigs(t *testing.T) {
	x25519, _ := ecdh.X25519().GenerateKey(rand.Reader)
	p256, _ := ecdh.P256().GenerateKey(rand.Reader)
	x, p := x25519.PublicKey().Bytes(), p256.PublicKey().Bytes()
	_, source := newTestECHKey(t, 0x29, true)
	for name, test := range map[string]struct {
		list          []byte
		usable, naive bool
	}{
		"x25519":              {listWith(t, 0x20, x, 1, 1, testPublicName, 0), true, true},
		"optional extension":  {listWith(t, 0x20, x, 1, 3, testPublicName, 0x1234), true, true},
		"p256":                {listWith(t, 0x10, p, 1, 1, testPublicName, 0), true, false},
		"kem":                 {listWith(t, 0xfffe, x, 1, 1, testPublicName, 0), false, false},
		"key":                 {listWith(t, 0x20, x[:31], 1, 1, testPublicName, 0), false, false},
		"kdf":                 {listWith(t, 0x20, x, 0xee, 1, testPublicName, 0), false, false},
		"aead":                {listWith(t, 0x20, x, 1, 0xee, testPublicName, 0), false, false},
		"export-only":         {listWith(t, 0x20, x, 1, 0xffff, testPublicName, 0), false, false},
		"export-only first":   {join(listWith(t, 0x20, x, 1, 0xffff, testPublicName, 0), listWith(t, 0x20, x, 1, 1, testPublicName, 0)), false, false},
		"export-only last":    {join(listWith(t, 0x20, x, 1, 1, testPublicName, 0), listWith(t, 0x20, x, 1, 0xffff, testPublicName, 0)), true, true},
		"export-only between": {join(listWith(t, 0x10, p, 1, 1, testPublicName, 0), listWith(t, 0x20, x, 1, 0xffff, testPublicName, 0), listWith(t, 0x20, x, 1, 1, testPublicName, 0)), true, true},
		"hkdf-sha384":         {listWith(t, 0x20, x, 2, 1, testPublicName, 0), true, false},
		"numeric name":        {listWith(t, 0x20, x, 1, 1, "192.0.2.1", 0), true, false},
		"hexadecimal name":    {listWith(t, 0x20, x, 1, 1, "example.0x1f", 0), true, false},
		"long label":          {listWith(t, 0x20, x, 1, 1, strings.Repeat("a", 64)+".com", 0), true, false},
		"public name":         {listWith(t, 0x20, x, 1, 1, "public_example.com", 0), false, false},
		"mandatory extension": {listWith(t, 0x20, x, 1, 1, testPublicName, 0x9234), false, false},
		"malformed":           {[]byte{0, 5, 1}, false, false},
		"no config":           {[]byte{0, 0}, false, false},
	} {
		t.Run(name, func(t *testing.T) {
			// what metacubex/tls itself does with it
			conn := &recordingConn{}
			_ = tls.Client(conn, &tls.Config{ServerName: testInnerName, EncryptedClientHelloConfigList: test.list}).Handshake()
			if conn.written != test.usable {
				t.Fatalf("handshake sent: %v, want %v", conn.written, test.usable)
			}
			for _, naive := range []bool{false, true} {
				want := test.usable && (!naive || test.naive)
				store := useStore(t)
				cfg := staticConfig(source)
				cfg.BoringSSL = naive
				if got := IsRetryConfigsUpdated(reject(cfg, testInnerName, source, test.list)); got != want {
					t.Fatalf("naive %v: accepted: %v, want %v", naive, got, want)
				}
				if (store.writes() != 0) != want {
					t.Fatal("wrong file writes")
				}
				// a damaged file
				forgetRetryConfigs()
				store.data[string((&Config{}).retryConfigsKey(testInnerName, source))] = test.list
				if got := !bytes.Equal(use(t, cfg, testInnerName), source); got != want {
					t.Fatalf("naive %v: used from the file: %v, want %v", naive, got, want)
				}
			}
		})
	}
}

type recordingConn struct {
	nopConn
	written bool
}

func (c *recordingConn) Write(b []byte) (int, error) { c.written = true; return len(b), nil }

// A rejection by someone without a valid certificate changes nothing, with every library.
func TestECHUntrustedRejectionChangesNothing(t *testing.T) {
	ca, otherCA := newTestCA(t), newTestCA(t)
	_, source := newTestECHKey(t, 0x29, true)
	_, learned := newTestECHKey(t, 0x30, true)
	for _, client := range testClients {
		for _, sendAsRetry := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/%v", client.name, sendAsRetry), func(t *testing.T) {
				store := useStore(t)
				key, _ := newTestECHKey(t, 0x7f, sendAsRetry)
				server := startTestServer(t, testServerOptions{
					echKeys:    func() []utls.EncryptedClientHelloKey { return []utls.EncryptedClientHelloKey{key} },
					publicCert: otherCA.issue(t, testPublicName),
					innerCert:  otherCA.issue(t, testInnerName),
				})
				cfg := staticConfig(source)
				if err := reject(cfg, testInnerName, source, learned); !IsRetryConfigsUpdated(err) {
					t.Fatal(err)
				}
				writes := store.writes()
				if err := client.client(t, cfg, server.addr, ca.pool); err == nil || IsRetryConfigsUpdated(err) {
					t.Fatalf("got %v", err)
				}
				if store.writes() != writes || !bytes.Equal(use(t, cfg, testInnerName), learned) {
					t.Fatal("the learned config was dropped")
				}
			})
		}
	}
}

// Concurrent connections of a node through a key change all succeed.
func TestECHConcurrentKeyChange(t *testing.T) {
	useStore(t)
	ca := newTestCA(t)
	_, source := newTestECHKey(t, 0x29, true)
	var current atomic.Pointer[utls.EncryptedClientHelloKey]
	server := startTestServer(t, testServerOptions{
		echKeys:    func() []utls.EncryptedClientHelloKey { return []utls.EncryptedClientHelloKey{*current.Load()} },
		publicCert: ca.issue(t, testPublicName),
		innerCert:  ca.issue(t, testInnerName),
	})
	cfg := staticConfig(source)
	for id := byte(0x30); id < 0x34; id++ {
		key, _ := newTestECHKey(t, id, true)
		current.Store(&key)
		var wg sync.WaitGroup
		for i := 0; i < 12; i++ {
			client := testClients[i%len(testClients)].client
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := RetryOnRejection(context.Background(), func() (any, error) {
					return nil, client(t, cfg, server.addr, ca.pool)
				}); err != nil {
					t.Error(err)
				}
			}()
		}
		wg.Wait()
	}
}

// Without a public name DNS is waited for as long as the dial can, and its failure is an error:
// no placeholder is offered to a server that is not known to support it.
func TestECHNoPlaceholderByDefault(t *testing.T) {
	useStore(t)
	setDNSTimes(t, 10*time.Millisecond, time.Minute)
	_, list := newTestECHKey(t, 0x29, true)
	var dnsErr error
	cfg := &Config{GetEncryptedClientHelloConfigList: func(context.Context, string) ([]byte, error) {
		time.Sleep(100 * time.Millisecond)
		return list, dnsErr
	}}
	if !bytes.Equal(use(t, cfg, testInnerName), list) {
		t.Fatal("slow DNS answer not used")
	}
	dnsErr = errors.New("refused")
	if _, err := cfg.echConfigList(context.Background(), testInnerName); !errors.Is(err, dnsErr) {
		t.Fatalf("got %v", err)
	}
}

// What a server sent under one public name is not used by nodes with another one: whoever owns
// a certificate for that name could otherwise choose the key that hides their server name.
func TestECHPublicNamesSeparate(t *testing.T) {
	useStore(t)
	node := func(publicName string) *Config {
		return &Config{Server: "192.0.2.1:443", PublicName: publicName, GetEncryptedClientHelloConfigList: func(context.Context, string) ([]byte, error) {
			return nil, errors.New("refused")
		}}
	}
	_, learned := newTestECHKey(t, 0x66, true)
	other := node("attacker.example")
	if err := reject(other, testInnerName, use(t, other, testInnerName), learned); !IsRetryConfigsUpdated(err) {
		t.Fatal(err)
	}
	for _, restarted := range []bool{false, true} {
		if restarted {
			forgetRetryConfigs()
		}
		if !bytes.Equal(use(t, node("attacker.example"), testInnerName), learned) {
			t.Fatal("not used by a node with the same public name")
		}
		if cfg := node(testPublicName); !cfg.IsPlaceholder(use(t, cfg, testInnerName)) {
			t.Fatal("used by a node with another public name")
		}
	}
}

// A config from the server that it rejects later, without sending another one, is dropped: the one
// from the configuration may work again. The file is not written for further rejections.
func TestECHLearnedConfigRejected(t *testing.T) {
	store := useStore(t)
	_, source := newTestECHKey(t, 0x29, true)
	_, learned := newTestECHKey(t, 0x30, true)
	cfg := staticConfig(source)
	for i := 0; i < 2; i++ { // two connections at once
		if err := reject(cfg, testInnerName, source, learned); !IsRetryConfigsUpdated(err) {
			t.Fatal(err)
		}
	}
	if store.writes() != 1 {
		t.Fatalf("%d writes for one config", store.writes())
	}
	if err := reject(cfg, testInnerName, use(t, cfg, testInnerName), nil); err == nil {
		t.Fatal("no error")
	}
	writes := store.writes()
	for _, restarted := range []bool{false, true} {
		if restarted {
			forgetRetryConfigs()
		}
		if !bytes.Equal(use(t, cfg, testInnerName), source) {
			t.Fatal("rejected config still used")
		}
		if err := reject(cfg, testInnerName, source, nil); err == nil || IsRetryConfigsUpdated(err) {
			t.Fatalf("got %v", err)
		}
	}
	if store.writes() != writes {
		t.Fatal("file written although nothing changed")
	}
}
