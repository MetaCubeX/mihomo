//go:build no_tsubasa

package convert_test

import (
	"testing"

	"github.com/metacubex/mihomo/common/convert"
	"github.com/stretchr/testify/require"
)

func TestConvertsV2RayTsubasaDisabled(t *testing.T) {
	nodes, err := convert.ConvertsV2Ray([]byte("tsubasa://test@example.org:15300#Node\ntrojan://test@example.org:443#Node"))
	require.NoError(t, err)
	require.Len(t, nodes, 1)
	require.Equal(t, "trojan", nodes[0]["type"])
	require.Equal(t, "Node", nodes[0]["name"])
}
