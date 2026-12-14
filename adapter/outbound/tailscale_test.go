//go:build with_gvisor && !no_tailscale

package outbound

import (
	"testing"

	"github.com/metacubex/mihomo/common/structure"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTailscaleOptionDecodeAdvertiseTags(t *testing.T) {
	decoder := structure.NewDecoder(structure.Option{TagName: "proxy", WeaklyTypedInput: true, KeyReplacer: structure.DefaultKeyReplacer})
	var option TailscaleOption
	err := decoder.Decode(map[string]any{
		"name":           "ts",
		"type":           "tailscale",
		"advertise-tags": []any{"tag:phone", "tag:mobile"},
	}, &option)
	require.NoError(t, err)
	assert.Equal(t, []string{"tag:phone", "tag:mobile"}, option.AdvertiseTags)
}

func TestNewTailscaleAdvertiseTags(t *testing.T) {
	ts, err := NewTailscale(TailscaleOption{
		Name:          "ts-advertise-tags",
		AuthKey:       "tskey-client-xxxx",
		AdvertiseTags: []string{"tag:phone"},
	})
	require.NoError(t, err)
	defer ts.Close()
	assert.Equal(t, []string{"tag:phone"}, ts.server.AdvertiseTags)
}

func TestNewTailscaleInvalidAdvertiseTags(t *testing.T) {
	for _, tags := range [][]string{{"phone"}, {"tag:"}, {"tag:phone", "tag:1phone"}} {
		_, err := NewTailscale(TailscaleOption{Name: "ts-invalid-tags", AdvertiseTags: tags})
		assert.Error(t, err, "tags: %v", tags)
	}
}
