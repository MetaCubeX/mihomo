//go:build windows

package sing_tun

import (
	"net"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/metacubex/mihomo/log"

	"golang.org/x/sys/windows"
)

// Windows tcpip.sys ignores IP_UNICAST_IF and IPV6_UNICAST_IF for unicast
// destinations when the bound outbound interface has Forwarding or WeakHostSend
// enabled for that address family. In that state, mihomo's own DIRECT/outbound
// packets (TCP, UDP, and raw ICMP/ICMPv6) are routed by destination again and
// re-enter the TUN adapter, causing DIRECT timeouts or ICMP echo loops.
//
// In particular, Windows Teredo (e.g. qualified after boot or reload via DoSvc
// or Group Policy) dynamically enables IPv6 WeakHostSend in ActiveStore across
// interfaces at runtime without changing the default interface.
//
// WeakHostSend on the outbound/TUN interfaces can be safely disabled so
// interface binding works as intended, without touching unrelated interfaces
// such as Teredo or virtual switches. Forwarding may be required by Mobile
// Hotspot, ICS, or WSL mirrored networking, so we only warn once about it.

const (
	weakHostBurstWindow   = 10 * time.Second
	weakHostBurstLimit    = 3
	weakHostBurstCooldown = 10 * time.Second
	weakHostErrorCooldown = 60 * time.Second
)

var (
	iphlpapi                = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetIpInterfaceEntry = iphlpapi.NewProc("GetIpInterfaceEntry")
	procSetIpInterfaceEntry = iphlpapi.NewProc("SetIpInterfaceEntry")
)

type interfaceOptionKey struct {
	index  uint32
	family uint16
}

type weakHostRetryState struct {
	nextAllowed time.Time
	windowStart time.Time
	burstCount  int
}

var interfaceOptionState struct {
	sync.Mutex
	forwardingWarned map[interfaceOptionKey]struct{}
	weakHostRetry    map[interfaceOptionKey]weakHostRetryState
	nowFn            func() time.Time
}

var checkPlatformMu sync.Mutex

func interfaceOptionNow() time.Time {
	if interfaceOptionState.nowFn != nil {
		return interfaceOptionState.nowFn()
	}
	return time.Now()
}

func checkPlatformInterfaceOptions(tunName string, interfaceName string, interfaceIndex int) {
	checkPlatformMu.Lock()
	defer checkPlatformMu.Unlock()
	if interfaceName != "" && interfaceName != tunName {
		if interfaceIndex <= 0 {
			if netInterface, err := net.InterfaceByName(interfaceName); err == nil {
				interfaceIndex = netInterface.Index
			}
		}
	} else {
		interfaceIndex = 0
	}

	tunIndex := 0
	if tunName != "" {
		if tunInterface, err := net.InterfaceByName(tunName); err == nil {
			tunIndex = tunInterface.Index
		}
	}

	if interfaceIndex <= 0 && tunIndex <= 0 {
		return
	}

	for _, family := range []uint16{windows.AF_INET, windows.AF_INET6} {
		if interfaceIndex > 0 {
			row, err := getIPInterfaceRow(family, uint32(interfaceIndex))
			if err == nil {
				handleWeakHostSend(row, "outbound", interfaceName)
				key := interfaceOptionKey{index: row.InterfaceIndex, family: family}
				if row.ForwardingEnabled != 0 && markForwardingWarned(key) {
					log.Warnln("[TUN] %s forwarding is enabled on outbound interface %q (index %d). "+
						"Windows ignores interface binding in this state and routes the core's own connections back into the TUN, "+
						"which can break TUN connectivity. Disable forwarding on that interface, exclude the affected destinations with "+
						"`tun.route-exclude-address`, or share the TUN interface instead. See https://github.com/MetaCubeX/mihomo/issues/3186",
						interfaceFamilyName(family), interfaceName, interfaceIndex)
				}
			}
		}

		if tunIndex > 0 && tunIndex != interfaceIndex {
			row, err := getIPInterfaceRow(family, uint32(tunIndex))
			if err == nil {
				handleWeakHostSend(row, "tun", tunName)
			}
		}
	}
}

func handleWeakHostSend(row windows.MibIpInterfaceRow, role string, name string) {
	if row.WeakHostSend == 0 {
		return
	}
	key := interfaceOptionKey{index: row.InterfaceIndex, family: row.Family}
	if !allowWeakHostDisable(key) {
		return
	}
	err := disableWeakHostSend(row)
	recordWeakHostDisableResult(key, err)
	if err != nil {
		log.Warnln("[TUN] failed to disable %s weak host send on %s interface %q (index %d): %s",
			interfaceFamilyName(row.Family), role, name, row.InterfaceIndex, err)
		return
	}
	log.Infoln("[TUN] disabled %s weak host send on %s interface %q (index %d), as Windows otherwise ignores interface binding",
		interfaceFamilyName(row.Family), role, name, row.InterfaceIndex)
}

func allowWeakHostDisable(key interfaceOptionKey) bool {
	interfaceOptionState.Lock()
	defer interfaceOptionState.Unlock()
	now := interfaceOptionNow()
	st, ok := interfaceOptionState.weakHostRetry[key]
	if !ok {
		return true
	}
	return !now.Before(st.nextAllowed)
}

func recordWeakHostDisableResult(key interfaceOptionKey, err error) {
	interfaceOptionState.Lock()
	defer interfaceOptionState.Unlock()
	if interfaceOptionState.weakHostRetry == nil {
		interfaceOptionState.weakHostRetry = make(map[interfaceOptionKey]weakHostRetryState)
	}
	now := interfaceOptionNow()
	st := interfaceOptionState.weakHostRetry[key]
	if err != nil {
		st.nextAllowed = now.Add(weakHostErrorCooldown)
		interfaceOptionState.weakHostRetry[key] = st
		return
	}
	if st.windowStart.IsZero() || now.Sub(st.windowStart) > weakHostBurstWindow {
		st.windowStart = now
		st.burstCount = 1
		st.nextAllowed = now
	} else {
		st.burstCount++
		if st.burstCount >= weakHostBurstLimit {
			st.nextAllowed = now.Add(weakHostBurstCooldown)
		} else {
			st.nextAllowed = now
		}
	}
	interfaceOptionState.weakHostRetry[key] = st
}

func markForwardingWarned(key interfaceOptionKey) bool {
	interfaceOptionState.Lock()
	defer interfaceOptionState.Unlock()
	if interfaceOptionState.forwardingWarned == nil {
		interfaceOptionState.forwardingWarned = make(map[interfaceOptionKey]struct{})
	}
	if _, ok := interfaceOptionState.forwardingWarned[key]; ok {
		return false
	}
	interfaceOptionState.forwardingWarned[key] = struct{}{}
	return true
}

func getIPInterfaceRow(family uint16, index uint32) (windows.MibIpInterfaceRow, error) {
	row := windows.MibIpInterfaceRow{
		Family:         family,
		InterfaceIndex: index,
	}
	ret, _, _ := procGetIpInterfaceEntry.Call(uintptr(unsafe.Pointer(&row)))
	if ret != 0 {
		return windows.MibIpInterfaceRow{}, syscall.Errno(ret)
	}
	return row, nil
}

func disableWeakHostSend(row windows.MibIpInterfaceRow) error {
	current := windows.MibIpInterfaceRow{
		Family:         row.Family,
		InterfaceLuid:  row.InterfaceLuid,
		InterfaceIndex: row.InterfaceIndex,
	}
	ret, _, _ := procGetIpInterfaceEntry.Call(uintptr(unsafe.Pointer(&current)))
	if ret != 0 {
		return syscall.Errno(ret)
	}
	if current.WeakHostSend == 0 {
		return nil
	}
	// https://stackoverflow.com/questions/54857292/setipinterfaceentry-returns-error-invalid-parameter
	switch current.Family {
	case windows.AF_INET:
		if current.SitePrefixLength > 32 {
			current.SitePrefixLength = 0
		}
	case windows.AF_INET6:
		if current.SitePrefixLength > 128 {
			current.SitePrefixLength = 128
		}
	}
	current.WeakHostSend = 0
	ret, _, _ = procSetIpInterfaceEntry.Call(uintptr(unsafe.Pointer(&current)))
	if ret != 0 {
		return syscall.Errno(ret)
	}
	return nil
}

func interfaceFamilyName(family uint16) string {
	if family == windows.AF_INET {
		return "IPv4"
	}
	return "IPv6"
}
