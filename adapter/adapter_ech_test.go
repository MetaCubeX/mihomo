package adapter

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/metacubex/mihomo/component/ech"
	C "github.com/metacubex/mihomo/constant"

	"github.com/metacubex/tls"
)

type echRejectingAdapter struct {
	C.ProxyAdapter
	dial func() error
}

func (a *echRejectingAdapter) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	return nil, a.dial()
}

func (a *echRejectingAdapter) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	return nil, a.dial()
}

// Proxy dials once more when the server rejected the ECH config and sent a new one.
func TestProxyRetryOnECHRejection(t *testing.T) {
	staleBase64, _, err := ech.GenECHConfig("public.example.com")
	if err != nil {
		t.Fatal(err)
	}
	currentBase64, _, err := ech.GenECHConfig("public.example.com")
	if err != nil {
		t.Fatal(err)
	}
	staleList, _ := base64.StdEncoding.DecodeString(staleBase64)
	currentList, _ := base64.StdEncoding.DecodeString(currentBase64)
	echConfig := &ech.Config{GetEncryptedClientHelloConfigList: func(ctx context.Context, serverName string) ([]byte, error) {
		return staleList, nil
	}}
	rejection := func(retryConfigList []byte) error {
		return echConfig.HandleHandshakeError(
			&tls.Config{ServerName: "inner.example.com", EncryptedClientHelloConfigList: staleList},
			&tls.ECHRejectionError{RetryConfigList: retryConfigList},
		)
	}
	otherErr := errors.New("connection refused")

	for _, tt := range []struct {
		name      string
		errs      []error // results of the successive dials
		wantDials int
		wantErr   bool
	}{
		{"retry-configs", []error{rejection(currentList), nil}, 2, false},
		{"retry-fails", []error{rejection(currentList), otherErr}, 2, true},
		{"no-retry-configs", []error{rejection(nil)}, 1, true},
		{"other-error", []error{otherErr}, 1, true},
		{"success", []error{nil}, 1, false},
	} {
		for _, udp := range []bool{false, true} {
			name := tt.name
			if udp {
				name += "/udp"
			}
			t.Run(name, func(t *testing.T) {
				dials := 0
				proxy := NewProxy(&echRejectingAdapter{dial: func() error {
					err := tt.errs[dials]
					dials++
					return err
				}})
				if udp {
					_, err = proxy.ListenPacketContext(context.Background(), &C.Metadata{})
				} else {
					_, err = proxy.DialContext(context.Background(), &C.Metadata{})
				}
				if (err != nil) != tt.wantErr {
					t.Fatalf("unexpected error: %v", err)
				}
				if dials != tt.wantDials {
					t.Fatalf("got %d dials, want %d", dials, tt.wantDials)
				}
			})
		}
	}
}
