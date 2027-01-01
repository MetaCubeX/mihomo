package dialer

import (
	"fmt"
	"net/netip"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	recoverRoute      func(int, int, [4]byte) error
	getBestRoute2     = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetBestRoute2")
	captureInterfaces = make(map[int]int)
	captureMu         sync.RWMutex
)

// RegisterTunInterface tracks only our own capture interfaces. A different
// interface in a route lookup is not by itself evidence of a loop.
func RegisterTunInterface(index int) func() {
	captureMu.Lock()
	captureInterfaces[index]++
	captureMu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			captureMu.Lock()
			defer captureMu.Unlock()
			captureInterfaces[index]--
			if captureInterfaces[index] == 0 {
				delete(captureInterfaces, index)
			}
		})
	}
}

// GetBestRoute2 takes a SOCKADDR_INET union and writes a MIB_IPFORWARD_ROW2.
// Only the interface index is needed from the 104-byte output.
type forwardRow struct {
	luid  uint64
	index uint32
	_     [92]byte
}

func bestRoute4(index int, ip [4]byte) int {
	if getBestRoute2.Find() != nil {
		return 0
	}
	var dest, source windows.RawSockaddrInet6
	*(*windows.RawSockaddrInet4)(unsafe.Pointer(&dest)) = windows.RawSockaddrInet4{Family: windows.AF_INET, Addr: ip}
	var row forwardRow
	rc, _, _ := syscall.SyscallN(getBestRoute2.Addr(), 0, uintptr(index), 0, uintptr(unsafe.Pointer(&dest)), 0, uintptr(unsafe.Pointer(&row)), uintptr(unsafe.Pointer(&source)))
	if rc != 0 {
		return 0
	}
	return int(row.index)
}

// With IPv4 forwarding (e.g. ICS), even IP_UNICAST_IF can send an
// outbound socket back into the capturing TUN. Check the actual destination
// before connect: the loopback detector cannot track an unfinished dial.
func checkTunRoute(index int, dst netip.Addr, lookup func(int, [4]byte) int) error {
	dst = dst.Unmap()
	if !dst.Is4() || !dst.IsGlobalUnicast() {
		return nil
	}
	captureMu.RLock()
	active := len(captureInterfaces) > 0
	captureMu.RUnlock()
	if !active {
		return nil
	}
	out := lookup(index, dst.As4())
	if out == 0 || out == index {
		return nil
	}
	captureMu.RLock()
	captured := captureInterfaces[out] > 0
	captureMu.RUnlock()
	if captured {
		if recoverRoute != nil {
			if err := recoverRoute(index, out, dst.As4()); err != nil {
				return fmt.Errorf("detected TUN re-entry, hotspot recovery: %w", err)
			}
			return nil
		}
		return fmt.Errorf("Windows routes %s via TUN interface %d despite binding to interface %d; check IPv4 forwarding and Internet Connection Sharing", dst, out, index)
	}
	return nil
}
