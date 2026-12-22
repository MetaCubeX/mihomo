//go:build !no_naive

package outbound

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/ca"
	"github.com/metacubex/mihomo/component/ech"
)

// A naive dial rejected with an outdated ECH config is dialed again, also when another
// connection received the new config first, so that this probe has nothing new to learn.
func TestNaiveECHRejectionRetried(t *testing.T) {
	rejected := errors.New("net::ERR_ECH_REJECTED")
	for _, test := range []struct {
		name     string
		probeErr error
		retried  bool
	}{
		{"probe learns the new config", ech.RetryConfigsUpdated(errors.New("tls: server rejected ECH")), true},
		{"another connection learned it first", nil, true},
		{"probe fails otherwise", errors.New("connection refused"), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			n := &Naive{echProbe: func(context.Context, []byte) error { return test.probeErr }}
			err := n.handleECHError(context.Background(), rejected)
			if ech.IsRetryConfigsUpdated(err) != test.retried || !errors.Is(err, rejected) {
				t.Fatalf("got %v", err)
			}
		})
	}
	n := &Naive{echProbe: func(context.Context, []byte) error { t.Fatal("probe for another error"); return nil }}
	other := errors.New("net::ERR_CONNECTION_REFUSED")
	if err := n.handleECHError(context.Background(), other); err != other {
		t.Fatalf("got %v", err)
	}
}

// A naive node with certificates of its own keeps what it receives in retry_configs to itself.
func TestNaiveOwnCA(t *testing.T) {
	config, _, err := ech.GenECHConfig("public.example.com")
	if err != nil {
		t.Fatal(err)
	}
	certificate, _, _, err := ca.NewRandomTLSKeyPair(ca.KeyPairTypeP256)
	if err != nil {
		t.Fatal(err)
	}
	for _, own := range []bool{false, true} {
		option := NaiveOption{
			Name:    "naive",
			Server:  "127.0.0.1",
			Port:    443,
			ECHOpts: ECHOptions{Enable: true, Config: config},
		}
		if own {
			option.CA = certificate
		}
		n, err := NewNaive(option)
		if err != nil {
			t.Fatal(err)
		}
		if (n.echConfig.Server == "127.0.0.1:443\x00") == own {
			t.Fatalf("ca set: %v, Server: %q", own, n.echConfig.Server)
		}
		_ = n.Close()
	}
}

// The probe after a rejected dial offers what the dial did, without another DNS query: that one
// can fail, or take the time the dial has left.
func TestNaiveProbeDoesNotQueryDNS(t *testing.T) {
	config, _, err := ech.GenECHConfig("public.example.com")
	if err != nil {
		t.Fatal(err)
	}
	list, err := base64.StdEncoding.DecodeString(config)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	received := make(chan []byte, 16)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.SetReadDeadline(time.Now().Add(time.Second))
			hello := make([]byte, 4096)
			n, _ := conn.Read(hello)
			received <- hello[:n]
			_ = conn.Close()
		}
	}()
	n, err := NewNaive(NaiveOption{
		Name:    "naive",
		Server:  "127.0.0.1",
		Port:    listener.Addr().(*net.TCPAddr).Port,
		SNI:     "secret.example.com",
		ECHOpts: ECHOptions{Enable: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	var queries atomic.Int32
	n.echConfig.GetEncryptedClientHelloConfigList = func(context.Context, string) ([]byte, error) {
		if queries.Add(1) > 1 {
			return nil, errors.New("no more answers")
		}
		return list, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err = n.resolveECH(ctx, "secret.example.com"); err != nil { // by the dial
		t.Fatal(err)
	}
	if err = n.handleECHError(ctx, errors.New("net::ERR_ECH_REJECTED")); err == nil {
		t.Fatal("handshake with a closed connection")
	}
	select {
	case hello := <-received:
		if !bytes.Contains(hello, []byte("public.example.com")) || bytes.Contains(hello, []byte("secret.example.com")) {
			t.Fatal("not the ECH config of the dial")
		}
	case <-ctx.Done():
		t.Fatal("no handshake")
	}
	if queries.Load() != 1 {
		t.Fatal("DNS queried again")
	}
}
