package listener

import (
	"testing"

	"github.com/metacubex/mihomo/adapter/inbound"
	C "github.com/metacubex/mihomo/constant"
	LC "github.com/metacubex/mihomo/listener/config"
	"github.com/metacubex/mihomo/listener/sing_tun"
)

func TestReCreateTunRecreatesWhenInterfaceGone(t *testing.T) {
	origNew := newTunListener
	origConf := LastTunConf
	origLister := tunLister
	t.Cleanup(func() {
		newTunListener = origNew
		LastTunConf = origConf
		tunLister = origLister
	})

	created := 0
	newTunListener = func(options LC.Tun, tunnel C.Tunnel, additions ...inbound.Addition) (*sing_tun.Listener, error) {
		created++
		return &sing_tun.Listener{}, nil
	}

	// Simulate an enabled TUN whose underlying interface disappeared (empty tunName -> InterfaceAlive() == false)
	// while LastTunConf still matches the incoming config.
	conf := LC.Tun{Enable: true, Device: "Meta"}
	LastTunConf = conf
	tunLister = &sing_tun.Listener{}

	ReCreateTun(conf, nil)

	if created != 1 {
		t.Fatalf("expected ReCreateTun to recreate stale TUN listener once, got %d", created)
	}
	if !LastTunConf.Enable {
		t.Fatalf("expected LastTunConf.Enable to remain true after recreation")
	}

	// Disabled config equal to LastTunConf should not recreate anything.
	created = 0
	disabledConf := LC.Tun{Enable: false}
	LastTunConf = disabledConf
	tunLister = nil

	ReCreateTun(disabledConf, nil)
	if created != 0 {
		t.Fatalf("expected disabled ReCreateTun not to create listener, got %d", created)
	}
}
