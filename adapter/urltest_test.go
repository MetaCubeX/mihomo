package adapter_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/utils"
	"github.com/stretchr/testify/assert"
)

func TestURLTestExpectedStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	proxy := adapter.NewProxy(outbound.NewDirect())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, expected := range []string{"204", "200-299", ""} {
		statuses, err := utils.NewUnsignedRanges[uint16](expected)
		if err != nil {
			t.Fatal(err)
		}
		delay, err := proxy.URLTest(ctx, srv.URL, statuses)
		if expected == "204" {
			assert.Error(t, err)
			assert.Zero(t, delay)
		} else {
			assert.NoError(t, err)
			assert.NotZero(t, delay)
		}
		assert.Equal(t, expected != "204", proxy.AliveForTestUrl(srv.URL))
		assert.True(t, proxy.AliveForTestUrl(""))
	}
}
