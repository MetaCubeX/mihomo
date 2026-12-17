package xhttp

import (
	"testing"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
	"github.com/stretchr/testify/assert"
)

func TestRequestPaddingDefaults(t *testing.T) {
	cfg := Config{XPaddingObfsMode: true, XPaddingBytes: "4-4"}
	stream := httptest.NewRequest(http.MethodPost, "https://example.org/path", nil)
	assert.NoError(t, cfg.FillStreamRequest(stream, ""))
	assert.Equal(t, "https://example.org/path?x_padding=XXXX", stream.Header.Get("X-Padding"))

	cfg.XPaddingHeader = "X-Custom"
	cfg.XPaddingKey = "pad"
	packet := httptest.NewRequest(http.MethodPost, "https://example.org/path", nil)
	assert.NoError(t, cfg.FillPacketRequest(packet, "session", "1", []byte("data")))
	assert.Equal(t, "https://example.org/path?pad=XXXX", packet.Header.Get("X-Custom"))

	cfg.XPaddingPlacement = PlacementHeader
	assert.NoError(t, cfg.FillStreamRequest(stream, ""))
	assert.Equal(t, "XXXX", stream.Header.Get("X-Custom"))

	cfg.XPaddingObfsMode = false
	assert.NoError(t, cfg.FillStreamRequest(stream, ""))
	assert.Equal(t, "https://example.org/path?x_padding=XXXX", stream.Header.Get("Referer"))
}
