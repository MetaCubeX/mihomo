package listener

import (
	"sync"
	"testing"

	C "github.com/metacubex/mihomo/constant"
	LC "github.com/metacubex/mihomo/listener/config"
	"github.com/metacubex/mihomo/tunnel"
)

func TestGetTunConfPreservesDisabledConfigFields(t *testing.T) {
	t.Cleanup(func() {
		Cleanup()
	})
	Cleanup()

	disabled := LC.Tun{
		Enable:    false,
		Stack:     C.TunSystem,
		AutoRoute: true,
	}
	ReCreateTun(disabled, tunnel.Tunnel)

	got := GetTunConf()
	if got.Enable {
		t.Fatalf("expected GetTunConf().Enable == false, got true")
	}
	if got.Stack != C.TunSystem || !got.AutoRoute {
		t.Fatalf("expected disabled TUN config fields to be preserved, got %+v", got)
	}
}

func TestCleanupAndReCreateTunRaceFree(t *testing.T) {
	t.Cleanup(func() {
		Cleanup()
	})
	Cleanup()

	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			ReCreateTun(LC.Tun{Enable: false, AutoRoute: i%2 == 0}, tunnel.Tunnel)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			Cleanup()
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			_ = GetTunConf()
		}
	}()
	wg.Wait()
}
