package adapter_test

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"testing"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
)

type healthTestAdapter struct {
	C.ProxyAdapter
	status int
}

func (a *healthTestAdapter) ProxyInfo() C.ProxyInfo { return C.ProxyInfo{} }
func (a *healthTestAdapter) Name() string           { return "test" }
func (a *healthTestAdapter) Addr() string           { return "test" }

func (a *healthTestAdapter) DialContext(_ context.Context, _ *C.Metadata) (C.Conn, error) {
	if a.status == 0 {
		return nil, errors.New("test dial failure")
	}
	client, server := net.Pipe()
	status := a.status
	go func() {
		defer server.Close()
		if _, err := http.ReadRequest(bufio.NewReader(server)); err != nil {
			return
		}
		_, _ = fmt.Fprintf(server, "HTTP/1.1 %d Test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", status)
	}()
	return outbound.NewConn(client, a), nil
}

func TestHealthFailureThreshold(t *testing.T) {
	a := &healthTestAdapter{}
	p := adapter.NewProxy(a)
	const first = "http://first.test/"
	const second = "http://second.test/"
	check := func(url string, expected utils.IntRanges[uint16]) {
		t.Helper()
		_, _ = p.URLTest(context.Background(), url, expected)
	}
	if !p.AliveForTestUrlWithThreshold(first, 3) {
		t.Fatal("initial state")
	}
	for i := 1; i <= 12; i++ {
		check(first, nil)
		if p.AliveForTestUrlWithThreshold("http://untested.test/", 3) {
			t.Fatal("untested URL should use global state")
		}
		if p.AliveForTestUrl(first) || p.AliveForTestUrlWithThreshold(first, 1) || p.AliveForTestUrlWithThreshold(first, 0) {
			t.Fatal("single failure should be down")
		}
		if got := p.AliveForTestUrlWithThreshold(first, 12); got != (i < 12) {
			t.Fatalf("failure %d: alive=%v", i, got)
		}
	}
	a.status = 200
	check(second, nil)
	if !p.AliveForTestUrl(second) || p.AliveForTestUrlWithThreshold(first, 12) {
		t.Fatal("URL states should be independent")
	}
	expected := utils.IntRanges[uint16]{utils.NewRange[uint16](204, 204)}
	check(first, expected)
	if p.AliveForTestUrlWithThreshold(first, 13) || !p.AliveForTestUrlWithThreshold(first, 14) {
		t.Fatal("status mismatch should increment once")
	}
	check(first, nil)
	if !p.AliveForTestUrl(first) || !p.AliveForTestUrlWithThreshold(first, 2) {
		t.Fatal("success should reset failures")
	}
	a.status = 0
	check(first, nil)
	if !p.AliveForTestUrlWithThreshold(first, 2) {
		t.Fatal("first failure after reset")
	}
}
