//go:build !no_tsubasa

package convert_test

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/metacubex/mihomo/common/convert"
	"github.com/stretchr/testify/require"
)

func TestConvertsV2RayTsubasa(t *testing.T) {
	raw := []byte("tsubasa://a:b:c%40%252F+%3A@example.org:65535?transport=udp&obfs=tls#Node%201\r\n" +
		"tsubasa://test@example.org:1?obfs=NONE&transport=UDP#Node%201\n" +
		"tsubasa://test@[2001:db8::1]:15300")
	for _, input := range [][]byte{raw, []byte(base64.StdEncoding.EncodeToString(raw))} {
		nodes, err := convert.ConvertsV2Ray(input)
		require.NoError(t, err)
		require.Len(t, nodes, 3)
		require.Equal(t, map[string]any{
			"type": "tsubasa", "name": "Node 1", "server": "example.org", "port": "65535",
			"password": "a:b:c@%2F+:", "obfs": true, "obfs-prefix": "tls", "udp": true,
		}, nodes[0])
		require.Equal(t, "Node 1-01", nodes[1]["name"])
		require.Equal(t, false, nodes[1]["obfs"])
		require.Equal(t, "none", nodes[1]["obfs-prefix"])
		require.Equal(t, "[2001:db8::1]:15300", nodes[2]["name"])
		require.Equal(t, "2001:db8::1", nodes[2]["server"])
		require.Equal(t, false, nodes[2]["obfs"])
		require.Equal(t, "", nodes[2]["obfs-prefix"])
	}
}

func TestConvertsV2RayTsubasaInvalid(t *testing.T) {
	var input strings.Builder
	for _, body := range []string{
		"host:1", "@host:1", "%zz@host:1", "test@:1", "test@host", "test@host:0",
		"test@host:65536", "test@host:abc", "test@host:1?transport=tcp", "test@host:1?obfs=other",
		"test@host:1?transport=udp&transport=tcp", "test@host:1?obfs=%zz",
		"test@host:1?via=proxy", "test@host:1?look=example.org",
	} {
		input.WriteString("tsubasa://" + body + "#Node\n")
	}
	input.WriteString("trojan://test@example.org:443#Node")
	nodes, err := convert.ConvertsV2Ray([]byte(input.String()))
	require.NoError(t, err)
	require.Len(t, nodes, 1)
	require.Equal(t, "trojan", nodes[0]["type"])
	require.Equal(t, "Node", nodes[0]["name"])
}
