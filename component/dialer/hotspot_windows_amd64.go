//go:build windows && amd64

package dialer

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unsafe"

	ole "github.com/go-ole/go-ole"
	"golang.org/x/sys/windows"
)

// Experimental: use the public WinRT tethering API on an interactive desktop.
// Do not alter persistent routes, disable forwarding, or enable a dormant hotspot.
// Vtable slots follow Windows.Networking.winmd. Each WinRT interface
// starts with three IUnknown and three IInspectable entries.
type winObject struct{ vtable *[13]uintptr }

func (o *winObject) release() {
	syscall.SyscallN(o.vtable[2], uintptr(unsafe.Pointer(o)))
}

func (o *winObject) get(slot int, out unsafe.Pointer) error {
	hr, _, _ := syscall.SyscallN(o.vtable[slot], uintptr(unsafe.Pointer(o)), uintptr(out))
	if int32(hr) < 0 {
		return fmt.Errorf("WinRT slot %d: HRESULT %#x", slot, uint32(hr))
	}
	return nil
}

func (o *winObject) object(slot int, arg uintptr, withArg bool) (*winObject, error) {
	var result *winObject
	if !withArg {
		if err := o.get(slot, unsafe.Pointer(&result)); err != nil {
			return nil, err
		}
	} else {
		hr, _, _ := syscall.SyscallN(o.vtable[slot], uintptr(unsafe.Pointer(o)), arg, uintptr(unsafe.Pointer(&result)))
		if int32(hr) < 0 {
			return nil, fmt.Errorf("WinRT slot %d: HRESULT %#x", slot, uint32(hr))
		}
	}
	if result == nil {
		return nil, fmt.Errorf("WinRT slot %d returned no object", slot)
	}
	return result, nil
}

func activation(class, iid string) (*winObject, error) {
	obj, err := ole.RoGetActivationFactory(class, ole.NewGUID(iid))
	if err != nil {
		return nil, err
	}
	return (*winObject)(unsafe.Pointer(obj)), nil
}

func profileManager(index int) (*winObject, error) {
	row := windows.MibIfRow2{InterfaceIndex: uint32(index)}
	if err := windows.GetIfEntry2Ex(windows.MibIfEntryNormalWithoutStatistics, &row); err != nil {
		return nil, err
	}
	info, err := activation("Windows.Networking.Connectivity.NetworkInformation", "{5074F851-950D-4165-9C15-365619481EEA}")
	if err != nil {
		return nil, err
	}
	defer info.release()
	profiles, err := info.object(6, 0, false) // GetConnectionProfiles
	if err != nil {
		return nil, err
	}
	defer profiles.release()
	var size uint32
	if err = profiles.get(7, unsafe.Pointer(&size)); err != nil {
		return nil, err
	}
	for i := uint32(0); i < size; i++ {
		p, err := profiles.object(6, uintptr(i), true) // IVectorView.GetAt
		if err != nil {
			return nil, err
		}
		var level uint32
		if p.get(7, unsafe.Pointer(&level)) != nil || level == 0 {
			p.release()
			continue
		}
		adapter, err := p.object(11, 0, false)
		if err != nil {
			p.release()
			continue
		}
		var id windows.GUID
		err = adapter.get(10, unsafe.Pointer(&id))
		adapter.release()
		if err != nil || id != row.InterfaceGuid {
			p.release()
			continue
		}
		defer p.release()
		factory, err := activation("Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager", "{5B235412-35F0-49E7-9B08-16D278FBAA42}")
		if err != nil {
			return nil, err
		}
		defer factory.release()
		return factory.object(7, uintptr(unsafe.Pointer(p)), true) // CreateFromConnectionProfile
	}
	return nil, fmt.Errorf("no active connection profile for index %d", index)
}

func (m *winObject) status() (uint32, uint32, error) {
	var state, clients uint32
	if err := m.get(8, unsafe.Pointer(&state)); err != nil {
		return 0, 0, err
	}
	err := m.get(7, unsafe.Pointer(&clients))
	return state, clients, err
}

const (
	startTethering = 11
	stopTethering  = 12
)

func (m *winObject) change(slot int) error {
	op, err := m.object(slot, 0, false)
	if err != nil {
		return err
	}
	defer op.release()
	iid := ole.NewGUID("{00000036-0000-0000-C000-000000000046}") // IAsyncInfo
	info, err := op.object(0, uintptr(unsafe.Pointer(iid)), true)
	runtime.KeepAlive(iid)
	if err != nil {
		return err
	}
	defer info.release()
	for deadline := time.Now().Add(7 * time.Second); time.Now().Before(deadline); {
		var status uint32
		if err := info.get(7, unsafe.Pointer(&status)); err != nil {
			return err
		}
		if status == 0 {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		if status != 1 {
			return fmt.Errorf("async status %d", status)
		}
		result, err := op.object(8, 0, false) // IAsyncOperation.GetResults
		if err != nil {
			return err
		}
		defer result.release()
		var code uint32
		if err := result.get(6, unsafe.Pointer(&code)); err != nil {
			return err
		}
		if code != 0 {
			return fmt.Errorf("tethering result %d", code)
		}
		return nil
	}
	return errors.New("tethering operation timed out")
}

func withRuntime(fn func() error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	err := ole.RoInitialize(1)
	if err != nil {
		if e, ok := err.(*ole.OleError); !ok || e.Code() != 1 {
			return err
		}
	}
	defer windows.NewLazySystemDLL("combase.dll").NewProc("RoUninitialize").Call()
	return fn()
}

func forwarding(index int) bool {
	row := windows.MibIpInterfaceRow{Family: windows.AF_INET, InterfaceIndex: uint32(index)}
	// x/sys models the trailing offload fields with extra padding on amd64.
	// The native row needs 168 bytes and ForwardingEnabled is at offset 41.
	if unsafe.Sizeof(row) < 168 || unsafe.Offsetof(row.ForwardingEnabled) != 41 {
		return false
	}
	rc, _, _ := syscall.SyscallN(windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetIpInterfaceEntry").Addr(), uintptr(unsafe.Pointer(&row)))
	return rc == 0 && row.ForwardingEnabled != 0
}

func canSwitchHotspot(state, clients uint32, uplinkForwarding bool) bool {
	const tetheringOn = 1
	return state == tetheringOn && clients == 0 && uplinkForwarding
}

func switchHotspot(uplink, tun int) error {
	return withRuntime(func() error {
		old, err := profileManager(uplink)
		if err != nil {
			return err
		}
		defer old.release()
		next, err := profileManager(tun)
		if err != nil {
			return err
		}
		defer next.release()
		state, n, err := old.status()
		if err != nil {
			return err
		}
		if !canSwitchHotspot(state, n, forwarding(uplink)) {
			return fmt.Errorf("hotspot state=%d clients=%d uplink forwarding=%v", state, n, forwarding(uplink))
		}
		if err := old.change(stopTethering); err != nil {
			return fmt.Errorf("stop hotspot: %w", err)
		}
		if err := next.change(startTethering); err != nil {
			if s, _, e := old.status(); e == nil && s == 2 {
				if restore := old.change(startTethering); restore != nil {
					return fmt.Errorf("start: %v, restore: %w", err, restore)
				}
			}
			return fmt.Errorf("start hotspot: %w", err)
		}
		return nil
	})
}

var recovery struct {
	sync.Mutex
	last time.Time
}

func init() {
	if os.Getenv("MIHOMO_EXPERIMENTAL_IDLE_HOTSPOT") == "1" {
		recoverRoute = tryHotspot
	}
}

func tryHotspot(uplink, tun int, dst [4]byte) error {
	recovery.Lock()
	defer recovery.Unlock()
	route := bestRoute4(uplink, dst)
	if route == uplink {
		return nil
	}
	captureMu.RLock()
	active := captureInterfaces[tun] > 0
	captureMu.RUnlock()
	if !active || route != tun {
		return errors.New("capture interface or route changed during recovery")
	}
	if time.Since(recovery.last) < time.Minute {
		return errors.New("hotspot recovery cooling down")
	}
	recovery.last = time.Now()
	if err := switchHotspot(uplink, tun); err != nil {
		return err
	}
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
		if !forwarding(uplink) && forwarding(tun) && bestRoute4(uplink, dst) == uplink {
			return nil
		}
		time.Sleep(150 * time.Millisecond)
	}
	return errors.New("uplink route did not recover")
}
