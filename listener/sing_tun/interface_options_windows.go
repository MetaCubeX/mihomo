//go:build windows

package sing_tun

import (
	"net"
	"sync"
	"syscall"
	"unsafe"

	"github.com/metacubex/mihomo/log"

	"golang.org/x/sys/windows"
)

// tcpip.sys ignores IP_UNICAST_IF and IPV6_UNICAST_IF for unicast destinations when the bound
// interface has forwarding or weak host send enabled for that family. When that happens mihomo's
// own outbound connections are routed by destination again and fall back into the TUN, which makes
// TUN mode lose connectivity while the interface keeps its forwarding flag.
//
// Weak host send can be disabled without changing routing behaviour, so do that automatically.
// Forwarding is required by Mobile Hotspot / Internet Connection Sharing / WSL mirrored networking,
// so only warn about it instead of changing a setting that other features depend on.

var (
	iphlpapi                = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetIpInterfaceEntry = iphlpapi.NewProc("GetIpInterfaceEntry")
	procSetIpInterfaceEntry = iphlpapi.NewProc("SetIpInterfaceEntry")
)

type interfaceOptionKey struct {
	index  uint32
	family uint16
}

var interfaceOptionState struct {
	sync.Mutex
	forwardingWarned map[interfaceOptionKey]struct{}
	weakHostChecked  map[interfaceOptionKey]struct{}
}

func checkPlatformInterfaceOptions(tunName string, interfaceName string, interfaceIndex int) {
	if interfaceName == "" || interfaceName == tunName {
		return
	}
	if interfaceIndex <= 0 {
		netInterface, err := net.InterfaceByName(interfaceName)
		if err != nil {
			return
		}
		interfaceIndex = netInterface.Index
	}

	for _, family := range []uint16{windows.AF_INET, windows.AF_INET6} {
		rows, err := getIPInterfaceRows(family)
		if err != nil {
			log.Debugln("[TUN] failed to query %s interface options: %s", interfaceFamilyName(family), err)
			continue
		}
		for _, row := range rows {
			key := interfaceOptionKey{index: row.InterfaceIndex, family: family}

			if row.WeakHostSend != 0 && markWeakHostChecked(key) {
				if err := disableWeakHostSend(row); err != nil {
					log.Warnln("[TUN] failed to disable %s weak host send on interface index %d: %s", interfaceFamilyName(family), row.InterfaceIndex, err)
				} else {
					log.Infoln("[TUN] disabled %s weak host send on interface index %d, as Windows otherwise ignores interface binding", interfaceFamilyName(family), row.InterfaceIndex)
				}
			}

			if int(row.InterfaceIndex) == interfaceIndex && row.ForwardingEnabled != 0 && markForwardingWarned(key) {
				log.Warnln("[TUN] %s forwarding is enabled on outbound interface %q (index %d). "+
					"Windows ignores interface binding in this state and routes the core's own connections back into the TUN, "+
					"which can break TUN connectivity. Disable forwarding on that interface, exclude the affected destinations with "+
					"`tun.route-exclude-address`, or share the TUN interface instead. See https://github.com/MetaCubeX/mihomo/issues/3186",
					interfaceFamilyName(family), interfaceName, interfaceIndex)
			}
		}
	}
}

func markWeakHostChecked(key interfaceOptionKey) bool {
	interfaceOptionState.Lock()
	defer interfaceOptionState.Unlock()
	if interfaceOptionState.weakHostChecked == nil {
		interfaceOptionState.weakHostChecked = make(map[interfaceOptionKey]struct{})
	}
	if _, ok := interfaceOptionState.weakHostChecked[key]; ok {
		return false
	}
	interfaceOptionState.weakHostChecked[key] = struct{}{}
	return true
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

// getIPInterfaceRows queries each interface separately instead of using GetIpInterfaceTable, so it
// only depends on the stable MIB_IPINTERFACE_ROW fields used here.
func getIPInterfaceRows(family uint16) ([]windows.MibIpInterfaceRow, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	rows := make([]windows.MibIpInterfaceRow, 0, len(interfaces))
	for _, netInterface := range interfaces {
		row := windows.MibIpInterfaceRow{
			Family:         family,
			InterfaceIndex: uint32(netInterface.Index),
		}
		ret, _, _ := procGetIpInterfaceEntry.Call(uintptr(unsafe.Pointer(&row)))
		if ret != 0 {
			// The interface may not have an address in this family.
			continue
		}
		rows = append(rows, row)
	}
	return rows, nil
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
