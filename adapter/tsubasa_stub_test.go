//go:build no_tsubasa

package adapter_test

import (
	"testing"

	"github.com/metacubex/mihomo/adapter"

	"github.com/stretchr/testify/require"
)

func TestTsubasaDisabled(t *testing.T) {
	_, err := adapter.ParseProxy(map[string]any{
		"name": "Test", "type": "tsubasa", "server": "127.0.0.1", "port": 15300,
		"password": "test",
	})
	require.ErrorContains(t, err, "no_tsubasa")
}
