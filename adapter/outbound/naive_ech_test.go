//go:build !no_naive

package outbound

import (
	"context"
	"errors"
	"testing"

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
