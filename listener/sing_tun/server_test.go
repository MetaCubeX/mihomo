package sing_tun

import (
	"errors"
	"net"
	"testing"

	LC "github.com/metacubex/mihomo/listener/config"
)

func TestListenerInterfaceAlive(t *testing.T) {
	orig := interfaceByName
	t.Cleanup(func() {
		interfaceByName = orig
	})

	t.Run("nil listener", func(t *testing.T) {
		var l *Listener
		if l.InterfaceAlive() {
			t.Fatalf("expected nil listener to report not alive")
		}
	})

	t.Run("closed listener", func(t *testing.T) {
		l := &Listener{closed: true, tunName: "Meta"}
		if l.InterfaceAlive() {
			t.Fatalf("expected closed listener to report not alive")
		}
	})

	t.Run("external file descriptor skips interface lookup", func(t *testing.T) {
		interfaceByName = func(name string) (*net.Interface, error) {
			return nil, errors.New("no such interface")
		}
		l := &Listener{options: LC.Tun{FileDescriptor: 42}, tunName: "tun0"}
		if !l.InterfaceAlive() {
			t.Fatalf("expected FileDescriptor listener to report alive")
		}
	})

	t.Run("missing interface", func(t *testing.T) {
		interfaceByName = func(name string) (*net.Interface, error) {
			return nil, errors.New("no such network interface")
		}
		l := &Listener{tunName: "Meta"}
		if l.InterfaceAlive() {
			t.Fatalf("expected missing interface to report not alive")
		}
	})

	t.Run("interface down", func(t *testing.T) {
		interfaceByName = func(name string) (*net.Interface, error) {
			return &net.Interface{Name: name, Flags: 0}, nil
		}
		l := &Listener{tunName: "Meta"}
		if l.InterfaceAlive() {
			t.Fatalf("expected down interface to report not alive")
		}
	})

	t.Run("interface up", func(t *testing.T) {
		interfaceByName = func(name string) (*net.Interface, error) {
			return &net.Interface{Name: name, Flags: net.FlagUp}, nil
		}
		l := &Listener{tunName: "Meta"}
		if !l.InterfaceAlive() {
			t.Fatalf("expected up interface to report alive")
		}
	})
}
