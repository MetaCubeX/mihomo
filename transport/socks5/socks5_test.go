package socks5

import (
	"errors"
	"io"
	"net"
	"testing"
)

func TestClientHandshakeReplyStatus(t *testing.T) {
	tests := []struct {
		name    string
		rep     byte
		wantErr error
	}{
		{"success", 0, nil},
		{"general failure", byte(ErrGeneralFailure), ErrGeneralFailure},
		{"connection not allowed", byte(ErrConnectionNotAllowed), ErrConnectionNotAllowed},
		{"network unreachable", byte(ErrNetworkUnreachable), ErrNetworkUnreachable},
		{"host unreachable", byte(ErrHostUnreachable), ErrHostUnreachable},
		{"connection refused", byte(ErrConnectionRefused), ErrConnectionRefused},
		{"ttl expired", byte(ErrTTLExpired), ErrTTLExpired},
		{"command not supported", byte(ErrCommandNotSupported), ErrCommandNotSupported},
		{"address not supported", byte(ErrAddressNotSupported), ErrAddressNotSupported},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			client, server := net.Pipe()
			serverDone := make(chan error, 1)

			go func() {
				defer server.Close()

				buf := make([]byte, MaxAddrLen)
				if _, err := io.ReadFull(server, buf[:3]); err != nil {
					serverDone <- err
					return
				}
				if _, err := server.Write([]byte{Version, 0}); err != nil {
					serverDone <- err
					return
				}
				if _, err := io.ReadFull(server, buf[:3]); err != nil {
					serverDone <- err
					return
				}
				if _, err := ReadAddr(server, buf); err != nil {
					serverDone <- err
					return
				}

				_, err := server.Write([]byte{
					Version, tc.rep, 0, AtypIPv4,
					127, 0, 0, 1, 0x1f, 0x90,
				})
				serverDone <- err
			}()

			replyAddr, err := ClientHandshake(client, ParseAddr("127.0.0.2:443"), CmdConnect, nil)
			_ = client.Close()

			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("ClientHandshake() error = %v, want nil", err)
				}
				if got, want := replyAddr.String(), "127.0.0.1:8080"; got != want {
					t.Fatalf("ClientHandshake() address = %q, want %q", got, want)
				}
			} else {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("ClientHandshake() error = %v, want %v", err, tc.wantErr)
				}
				if replyAddr != nil {
					t.Fatalf("ClientHandshake() address = %v, want nil", replyAddr)
				}
			}

			<-serverDone
		})
	}
}
