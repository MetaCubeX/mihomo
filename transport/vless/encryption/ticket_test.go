package encryption

import (
	"encoding/base64"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// The monotonic clock stands still while a device sleeps, the server drops its
// tickets by the wall clock. An expiry with a monotonic reading is compared by
// that reading and outlives the ticket.
func TestTicketExpiryIsWallClock(t *testing.T) {
	privateKey, password, _, err := GenX25519("")
	require.NoError(t, err)
	key, err := base64.RawURLEncoding.DecodeString(privateKey)
	require.NoError(t, err)
	publicKey, err := base64.RawURLEncoding.DecodeString(password)
	require.NoError(t, err)
	server, client := &ServerInstance{}, &ClientInstance{}
	require.NoError(t, server.Init([][]byte{key}, 0, 600, 600, ""))
	defer server.Close()
	require.NoError(t, client.Init([][]byte{publicKey}, 0, 1, ""))

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	done := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			_, err = server.Handshake(conn, nil)
		}
		done <- err
	}()
	conn, err := net.Dial("tcp", listener.Addr().String())
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(10*time.Second)))
	_, err = client.Handshake(conn)
	require.NoError(t, err)
	require.NoError(t, <-done)

	require.WithinDuration(t, time.Now().Add(600*time.Second), client.Expire, time.Minute)
	require.Equal(t, client.Expire.Round(0), client.Expire, "Expire has a monotonic reading")
	require.NotContains(t, client.Expire.String(), " m=")
}
