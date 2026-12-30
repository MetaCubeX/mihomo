package vmess

import (
	"bufio"
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/metacubex/http"
	"github.com/stretchr/testify/require"
)

// ed=N in the path is the notation of Xray-core. For WebSocket it moves the
// first bytes into a header, for HTTPUpgrade it sends them right after the
// request, without waiting for the response.
func TestHTTPUpgradeEarlyDataInPath(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	deadline := time.Now().Add(5 * time.Second)
	require.NoError(t, client.SetDeadline(deadline))
	require.NoError(t, server.SetDeadline(deadline))

	type result struct {
		request *http.Request
		data    string
		err     error
	}
	received := make(chan result, 1)
	go func() {
		var r result
		reader := bufio.NewReader(server)
		if r.request, r.err = http.ReadRequest(reader); r.err == nil {
			data := make([]byte, len("hello"))
			_, r.err = io.ReadFull(reader, data)
			r.data = string(data)
		}
		received <- r
		_, _ = io.WriteString(server, "HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\nworld")
	}()

	conn, err := StreamWebsocketConn(context.Background(), client, &WebsocketConfig{
		Host:             "example.com",
		Port:             "80",
		Path:             "/path?ed=2560&a=b",
		Headers:          http.Header{},
		V2rayHttpUpgrade: true,
	})
	require.NoError(t, err)
	_, err = conn.Write([]byte("hello"))
	require.NoError(t, err)

	r := <-received
	require.NoError(t, r.err)
	require.Equal(t, "hello", r.data)
	require.Equal(t, "/path?a=b", r.request.URL.String())
	require.Empty(t, r.request.Header.Get("Sec-WebSocket-Protocol"))

	answer := make([]byte, len("world"))
	_, err = io.ReadFull(conn, answer)
	require.NoError(t, err)
	require.Equal(t, "world", string(answer))
}
