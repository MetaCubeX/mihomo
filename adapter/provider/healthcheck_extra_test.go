package provider

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/singledo"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"

	"github.com/stretchr/testify/require"
)

type noopURLTestProxy struct {
	C.Proxy
	name string
}

func (p *noopURLTestProxy) Name() string                      { return p.name }
func (p *noopURLTestProxy) AliveForTestUrl(string) bool       { return true }
func (p *noopURLTestProxy) LastDelayForTestUrl(string) uint16 { return 1 }
func (p *noopURLTestProxy) URLTest(ctx context.Context, url string, expectedStatus utils.IntRanges[uint16]) (uint16, error) {
	return 1, nil
}

func TestHealthCheck_InvalidFilterRegexDoesNotPanic(t *testing.T) {
	p := &noopURLTestProxy{name: "node-1"}
	hc := NewHealthCheck([]C.Proxy{p}, "https://example.com/default", 1000, 60, false, nil)
	defer hc.close()

	hc.registerHealthCheckTask("https://example.com/extra", nil, "[unclosed-regex", 60)

	require.NotPanics(t, func() {
		hc.check()
	})
}

func TestHealthCheck_ConcurrentRegisterAndCheckNoExtraRace(t *testing.T) {
	proxies := []C.Proxy{
		&noopURLTestProxy{name: "sg-1"},
		&noopURLTestProxy{name: "jp-1"},
	}
	hc := NewHealthCheck(proxies, "https://example.com/default", 1000, 60, false, nil)
	hc.singleDo = singledo.NewSingle[struct{}](0)
	defer hc.close()

	var wg sync.WaitGroup
	stop := make(chan struct{})

	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			hc.registerHealthCheckTask(
				fmt.Sprintf("https://example.com/extra-%d", i%16),
				nil,
				fmt.Sprintf("sg-%d", i%8),
				60,
			)
		}
	}()

	deadline := time.Now().Add(120 * time.Millisecond)
	for time.Now().Before(deadline) {
		hc.singleDo.Reset()
		hc.check()
	}

	close(stop)
	wg.Wait()
}
