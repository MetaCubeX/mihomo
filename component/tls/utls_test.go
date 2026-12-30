package tls

import (
	"net"
	"testing"

	utls "github.com/metacubex/utls"
	"github.com/stretchr/testify/require"
)

// Chrome sends ALPS only next to h2, so a ClientHello with http/1.1 alone in
// its ALPN has none.
func TestWebsocketHandshakeStateHasNoALPS(t *testing.T) {
	alps := func(c *UConn) (n int) {
		for _, extension := range c.Extensions {
			switch extension.(type) {
			case *utls.ApplicationSettingsExtension, *utls.ApplicationSettingsExtensionNew:
				n++
			}
		}
		return
	}
	for _, name := range []string{"chrome", "chrome120", "firefox"} {
		id, ok := GetFingerprint(name)
		require.True(t, ok)
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()

		c := UClient(client, &utls.Config{ServerName: "example.org"}, id)
		require.NoError(t, c.BuildHandshakeState())
		if name != "firefox" {
			require.Equal(t, 1, alps(c), name)
		}

		c = UClient(client, &utls.Config{ServerName: "example.org"}, id)
		require.NoError(t, BuildWebsocketHandshakeState(c, &utls.Config{}))
		require.Zero(t, alps(c), name)
		for _, extension := range c.Extensions {
			if alpn, ok := extension.(*utls.ALPNExtension); ok {
				require.Equal(t, []string{"http/1.1"}, alpn.AlpnProtocols)
			}
		}
	}
}
