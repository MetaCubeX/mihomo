package geodata

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
	"github.com/stretchr/testify/assert"
)

func TestDownloadToPath(t *testing.T) {
	data := []byte("geodata file content")

	testCases := []struct {
		name    string
		handler http.HandlerFunc
		wantErr bool
	}{
		{
			name: "OK",
			handler: func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write(data)
			},
		},
		{
			name: "NotFound",
			handler: func(w http.ResponseWriter, r *http.Request) {
				http.NotFound(w, r)
			},
			wantErr: true,
		},
		{
			name: "Truncated",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Length", "1000")
				_, _ = w.Write(data)
			},
			wantErr: true,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			server := httptest.NewServer(testCase.handler)
			defer server.Close()

			path := filepath.Join(t.TempDir(), "GeoSite.dat")
			err := downloadToPath(server.URL, path)

			_, tmpErr := os.Stat(path + ".tmp")
			assert.True(t, os.IsNotExist(tmpErr))

			if testCase.wantErr {
				assert.Error(t, err)
				_, err = os.Stat(path)
				assert.True(t, os.IsNotExist(err))
				return
			}
			assert.NoError(t, err)
			buf, err := os.ReadFile(path)
			assert.NoError(t, err)
			assert.Equal(t, data, buf)
		})
	}
}
