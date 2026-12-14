package route

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outboundgroup"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
)

type stubSelectableGroup struct {
	outboundgroup.ProxyGroup
	name      string
	groupType C.AdapterType
	fixed     string
}

func (g *stubSelectableGroup) Name() string        { return g.name }
func (g *stubSelectableGroup) Type() C.AdapterType { return g.groupType }
func (g *stubSelectableGroup) Set(name string) error {
	g.fixed = name
	return nil
}
func (g *stubSelectableGroup) ForceSet(name string) {
	g.fixed = name
}
func (g *stubSelectableGroup) URLTest(ctx context.Context, url string, expectedStatus utils.IntRanges[uint16]) (map[string]uint16, error) {
	return map[string]uint16{"node-a": 25}, nil
}

func TestGetGroupDelayKeepFixed(t *testing.T) {
	t.Run("keep-fixed=true preserves fixed selection", func(t *testing.T) {
		g := &stubSelectableGroup{name: "auto", groupType: C.URLTest, fixed: "node-a"}
		req := httptest.NewRequest(http.MethodGet, "/group/auto/delay?url=https://example.com&timeout=5000&keep-fixed=true", nil)
		req = req.WithContext(context.WithValue(req.Context(), CtxKeyProxy, C.Proxy(adapter.NewProxy(g))))
		rec := httptest.NewRecorder()

		getGroupDelay(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected status 200, got %d (%s)", rec.Code, rec.Body.String())
		}
		if g.fixed != "node-a" {
			t.Fatalf("expected fixed selection to remain %q, got %q", "node-a", g.fixed)
		}
		var delays map[string]uint16
		if err := json.Unmarshal(rec.Body.Bytes(), &delays); err != nil {
			t.Fatalf("unmarshal response: %v", err)
		}
		if delays["node-a"] != 25 {
			t.Fatalf("expected delay 25, got %d", delays["node-a"])
		}
	})

	t.Run("default clears fixed selection on non-Selector group", func(t *testing.T) {
		g := &stubSelectableGroup{name: "auto", groupType: C.URLTest, fixed: "node-a"}
		req := httptest.NewRequest(http.MethodGet, "/group/auto/delay?url=https://example.com&timeout=5000", nil)
		req = req.WithContext(context.WithValue(req.Context(), CtxKeyProxy, C.Proxy(adapter.NewProxy(g))))
		rec := httptest.NewRecorder()

		getGroupDelay(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected status 200, got %d (%s)", rec.Code, rec.Body.String())
		}
		if g.fixed != "" {
			t.Fatalf("expected fixed selection to be cleared, got %q", g.fixed)
		}
	})

	t.Run("invalid timeout does not clear fixed selection", func(t *testing.T) {
		g := &stubSelectableGroup{name: "auto", groupType: C.URLTest, fixed: "node-a"}
		req := httptest.NewRequest(http.MethodGet, "/group/auto/delay?url=https://example.com&timeout=bad", nil)
		req = req.WithContext(context.WithValue(req.Context(), CtxKeyProxy, C.Proxy(adapter.NewProxy(g))))
		rec := httptest.NewRecorder()

		getGroupDelay(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected status 400, got %d", rec.Code)
		}
		if g.fixed != "node-a" {
			t.Fatalf("expected fixed selection to remain %q on 400, got %q", "node-a", g.fixed)
		}
	})
}
