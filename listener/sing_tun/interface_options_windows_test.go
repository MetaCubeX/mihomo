//go:build windows

package sing_tun

import (
	"testing"

	"golang.org/x/sys/windows"
)

func resetInterfaceOptionState() {
	interfaceOptionState.Lock()
	interfaceOptionState.forwardingWarned = nil
	interfaceOptionState.weakHostChecked = nil
	interfaceOptionState.Unlock()
}

func TestInterfaceOptionState(t *testing.T) {
	resetInterfaceOptionState()
	t.Cleanup(resetInterfaceOptionState)

	key := interfaceOptionKey{index: 1, family: windows.AF_INET}
	if !markForwardingWarned(key) {
		t.Fatal("first forwarding warning should be recorded")
	}
	if markForwardingWarned(key) {
		t.Fatal("forwarding warning should only be recorded once")
	}
	if !markWeakHostChecked(key) {
		t.Fatal("first weak host check should be recorded")
	}
	if markWeakHostChecked(key) {
		t.Fatal("weak host check should only be recorded once")
	}
}

func TestGetIPInterfaceRows(t *testing.T) {
	rows, err := getIPInterfaceRows(windows.AF_INET)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) == 0 {
		t.Skip("no IPv4 interfaces")
	}
	for _, row := range rows {
		if row.Family != windows.AF_INET {
			t.Errorf("unexpected address family: got %d, want %d", row.Family, windows.AF_INET)
		}
		if row.InterfaceIndex == 0 {
			t.Error("unexpected zero interface index")
		}
	}
}

func TestCheckPlatformInterfaceOptionsNoop(t *testing.T) {
	resetInterfaceOptionState()
	t.Cleanup(resetInterfaceOptionState)

	checkPlatformInterfaceOptions("Mihomo", "", 0)
	checkPlatformInterfaceOptions("Mihomo", "Mihomo", 0)
	checkPlatformInterfaceOptions("Mihomo", "no-such-interface", 0)

	interfaceOptionState.Lock()
	defer interfaceOptionState.Unlock()
	if len(interfaceOptionState.forwardingWarned) != 0 {
		t.Fatal("no forwarding warning should be recorded for empty or TUN interfaces")
	}
}

func TestInterfaceFamilyName(t *testing.T) {
	if got := interfaceFamilyName(windows.AF_INET); got != "IPv4" {
		t.Fatalf("unexpected IPv4 name: %s", got)
	}
	if got := interfaceFamilyName(windows.AF_INET6); got != "IPv6" {
		t.Fatalf("unexpected IPv6 name: %s", got)
	}
}
