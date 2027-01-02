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

type stubDelayProxy struct {
	C.Proxy
	urlTest func(ctx context.Context, url string, expectedStatus utils.IntRanges[uint16]) (uint16, error)
}

func (p *stubDelayProxy) URLTest(ctx context.Context, url string, expectedStatus utils.IntRanges[uint16]) (uint16, error) {
	return p.urlTest(ctx, url, expectedStatus)
}

func TestGetProxyDelayTimeoutInt32(t *testing.T) {
	var gotDeadline time.Duration
	proxy := &stubDelayProxy{
		urlTest: func(ctx context.Context, url string, expectedStatus utils.IntRanges[uint16]) (uint16, error) {
			deadline, ok := ctx.Deadline()
			if !ok {
				t.Fatalf("expected context deadline")
			}
			gotDeadline = time.Until(deadline)
			return 12, nil
		},
	}

	req := httptest.NewRequest(http.MethodGet, "/proxies/test/delay?url=https://example.com&timeout=35000", nil)
	req = req.WithContext(context.WithValue(req.Context(), CtxKeyProxy, C.Proxy(proxy)))
	rec := httptest.NewRecorder()

	getProxyDelay(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200 for int32 timeout 35000, got %d (%s)", rec.Code, rec.Body.String())
	}
	if gotDeadline < 30*time.Second || gotDeadline > 36*time.Second {
		t.Fatalf("unexpected context timeout duration: %v", gotDeadline)
	}
	var resp struct {
		Delay uint16 `json:"delay"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if resp.Delay != 12 {
		t.Fatalf("expected delay 12, got %d", resp.Delay)
	}

	// Overflowing int32 should still return 400 Bad Request.
	badReq := httptest.NewRequest(http.MethodGet, "/proxies/test/delay?url=https://example.com&timeout=2147483648", nil)
	badReq = badReq.WithContext(context.WithValue(badReq.Context(), CtxKeyProxy, C.Proxy(proxy)))
	badRec := httptest.NewRecorder()
	getProxyDelay(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected status 400 for int32 overflow, got %d", badRec.Code)
	}
}
