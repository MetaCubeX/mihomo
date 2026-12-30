package xhttp

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The names are what an Xray-core server reads when its config sets no
// uplinkDataKey.
func TestUplinkDataKeyDefaults(t *testing.T) {
	const payload = "aGVsbG8" // "hello"
	header := func(req *http.Request, name string) string { return req.Header.Get(name) }
	cookie := func(req *http.Request, name string) string {
		c, err := req.Cookie(name)
		if err != nil {
			return ""
		}
		return c.Value
	}
	for _, tt := range []struct {
		placement, key, name string
		get                  func(*http.Request, string) string
	}{
		{PlacementHeader, "", "X-Data-0", header},
		{PlacementHeader, "X-Custom", "X-Custom-0", header},
		{PlacementCookie, "", "x_data_0", cookie},
		{PlacementCookie, "custom", "custom_0", cookie},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Config{UplinkDataPlacement: tt.placement, UplinkDataKey: tt.key}
			req := httptest.NewRequest(http.MethodPost, "https://example.com/xhttp/", nil)
			require.NoError(t, cfg.FillPacketRequest(req, "session", "0", []byte("hello")))
			assert.Equal(t, payload, tt.get(req, tt.name))
		})
	}
}

// A server without uplink-data-key takes the names an Xray-core client sends.
func TestServerUplinkDataKeyDefaults(t *testing.T) {
	for _, tt := range []struct {
		name, placement string
		add             func(*http.Request)
	}{
		{"header", PlacementHeader, func(r *http.Request) { r.Header.Set("X-Data-0", "aGVsbG8") }},
		{"auto header", PlacementAuto, func(r *http.Request) { r.Header.Set("X-Data-0", "aGVsbG8") }},
		{"auto cookie", PlacementAuto, func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "x_data_0", Value: "aGVsbG8"}) }},
		{"cookie", PlacementCookie, func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "x_data_0", Value: "aGVsbG8"}) }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			conns := make(chan net.Conn, 1)
			handler, err := NewServerHandler(ServerOption{
				Config:      Config{Path: "/xhttp", Mode: "packet-up", UplinkDataPlacement: tt.placement},
				ConnHandler: func(conn net.Conn) { conns <- conn },
			})
			require.NoError(t, err)
			server := httptest.NewServer(handler)
			defer server.Close()

			do := func(method, path string, add func(*http.Request)) *http.Response {
				req, err := http.NewRequest(method, server.URL+path, nil)
				require.NoError(t, err)
				padding := Config{}
				require.NoError(t, padding.FillStreamRequest(req, ""))
				req.URL.Path = path
				if add != nil {
					add(req)
				}
				resp, err := server.Client().Do(req)
				require.NoError(t, err)
				require.Equal(t, http.StatusOK, resp.StatusCode)
				return resp
			}
			_ = do(http.MethodPost, "/xhttp/session/0", tt.add).Body.Close()
			download := do(http.MethodGet, "/xhttp/session", nil)
			defer download.Body.Close()

			conn := <-conns
			defer conn.Close()
			require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
			got := make([]byte, 5)
			_, err = io.ReadFull(conn, got)
			require.NoError(t, err)
			assert.Equal(t, "hello", string(got))
		})
	}
}

func TestUplinkHTTPMethodIsUpperCased(t *testing.T) {
	assert.Equal(t, "POST", (&Config{}).GetNormalizedUplinkHTTPMethod())
	assert.Equal(t, "PUT", (&Config{UplinkHTTPMethod: "put"}).GetNormalizedUplinkHTTPMethod())
}
