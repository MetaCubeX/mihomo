package route

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
)

type stubUnifiedDelayProxy struct {
	C.Proxy
	urlTest func(ctx context.Context, url string, expectedStatus utils.IntRanges[uint16]) (uint16, error)
}

func (p *stubUnifiedDelayProxy) URLTest(ctx context.Context, url string, expectedStatus utils.IntRanges[uint16]) (uint16, error) {
	return p.urlTest(ctx, url, expectedStatus)
}

func TestGetProxyDelaySuccessAfterContextDeadline(t *testing.T) {
	// Simulates unified-delay where the first HEAD succeeded quickly,
	// then the ignored second HEAD hit the context deadline.
	proxy := &stubUnifiedDelayProxy{
		urlTest: func(ctx context.Context, url string, expectedStatus utils.IntRanges[uint16]) (uint16, error) {
			<-ctx.Done()
			return 7, nil
		},
	}

	req := httptest.NewRequest(http.MethodGet, "/proxies/test/delay?url=https://example.com&timeout=50", nil)
	req = req.WithContext(context.WithValue(req.Context(), CtxKeyProxy, C.Proxy(proxy)))
	rec := httptest.NewRecorder()

	getProxyDelay(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200 when URLTest succeeded before deadline, got %d (%s)", rec.Code, rec.Body.String())
	}
	var resp struct {
		Delay uint16 `json:"delay"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if resp.Delay != 7 {
		t.Fatalf("expected delay 7, got %d", resp.Delay)
	}
}

func TestGetProxyDelayTimeoutReturns504(t *testing.T) {
	proxy := &stubUnifiedDelayProxy{
		urlTest: func(ctx context.Context, url string, expectedStatus utils.IntRanges[uint16]) (uint16, error) {
			select {
			case <-ctx.Done():
				return 0, ctx.Err()
			case <-time.After(time.Second):
				return 1000, nil
			}
		},
	}

	req := httptest.NewRequest(http.MethodGet, "/proxies/test/delay?url=https://example.com&timeout=50", nil)
	req = req.WithContext(context.WithValue(req.Context(), CtxKeyProxy, C.Proxy(proxy)))
	rec := httptest.NewRecorder()

	getProxyDelay(rec, req)

	if rec.Code != http.StatusGatewayTimeout {
		t.Fatalf("expected status 504 on timeout failure, got %d (%s)", rec.Code, rec.Body.String())
	}
}
