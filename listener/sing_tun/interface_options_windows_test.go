//go:build windows

package sing_tun

import (
	"errors"
	"net"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func resetInterfaceOptionState() {
	interfaceOptionState.Lock()
	interfaceOptionState.forwardingWarned = nil
	interfaceOptionState.weakHostRetry = nil
	interfaceOptionState.nowFn = nil
	interfaceOptionState.Unlock()
}

func TestInterfaceOptionState(t *testing.T) {
	resetInterfaceOptionState()
	t.Cleanup(resetInterfaceOptionState)

	now := time.Unix(1000, 0)
	interfaceOptionState.nowFn = func() time.Time { return now }

	key := interfaceOptionKey{index: 10, family: windows.AF_INET6}
	if !markForwardingWarned(key) {
		t.Fatal("first forwarding warning should be recorded")
	}
	if markForwardingWarned(key) {
		t.Fatal("forwarding warning should only be recorded once")
	}

	// Runtime WeakHostSend re-enablement (e.g. Teredo qualifying after startup) must be allowed again.
	for i := 0; i < weakHostBurstLimit-1; i++ {
		if !allowWeakHostDisable(key) {
			t.Fatalf("attempt %d should be allowed", i+1)
		}
		recordWeakHostDisableResult(key, nil)
		now = now.Add(500 * time.Millisecond)
	}

	// Hitting burst limit inside burst window enforces cooldown to avoid tug-of-war spinning.
	if !allowWeakHostDisable(key) {
		t.Fatal("final attempt before burst cooldown should be allowed")
	}
	recordWeakHostDisableResult(key, nil)
	if allowWeakHostDisable(key) {
		t.Fatal("should be rate-limited after burst limit")
	}

	now = now.Add(weakHostBurstCooldown)
	if !allowWeakHostDisable(key) {
		t.Fatal("should be allowed again after burst cooldown")
	}

	// Errors back off for weakHostErrorCooldown.
	recordWeakHostDisableResult(key, errors.New("access denied"))
	if allowWeakHostDisable(key) {
		t.Fatal("should back off after error")
	}
	now = now.Add(weakHostErrorCooldown)
	if !allowWeakHostDisable(key) {
		t.Fatal("should retry after error cooldown")
	}
}

func TestGetIPInterfaceRow(t *testing.T) {
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	var checked int
	for _, netInterface := range ifaces {
		row, err := getIPInterfaceRow(windows.AF_INET, uint32(netInterface.Index))
		if err != nil {
			continue
		}
		if row.Family != windows.AF_INET {
			t.Errorf("unexpected family: got %d, want %d", row.Family, windows.AF_INET)
		}
		if row.InterfaceIndex != uint32(netInterface.Index) {
			t.Errorf("unexpected index: got %d, want %d", row.InterfaceIndex, netInterface.Index)
		}
		checked++
	}
	if checked == 0 {
		t.Skip("no IPv4 interfaces returned by GetIpInterfaceEntry")
	}
}

func TestCheckPlatformInterfaceOptionsNoop(t *testing.T) {
	resetInterfaceOptionState()
	t.Cleanup(resetInterfaceOptionState)

	checkPlatformInterfaceOptions("MetaNoSuchTun", "", 0)
	checkPlatformInterfaceOptions("MetaNoSuchTun", "MetaNoSuchTun", 0)
	checkPlatformInterfaceOptions("MetaNoSuchTun", "no-such-interface", 0)

	interfaceOptionState.Lock()
	defer interfaceOptionState.Unlock()
	if len(interfaceOptionState.forwardingWarned) != 0 {
		t.Fatal("no forwarding warning should be recorded for empty or nonexistent interfaces")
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
