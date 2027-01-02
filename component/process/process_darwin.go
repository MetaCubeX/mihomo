package process

import (
	"encoding/binary"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	procpidpathinfo     = 0xb
	procpidpathinfosize = 1024
	proccallnumpidinfo  = 0x2
)

var structSize = func() int {
	value, _ := syscall.Sysctl("kern.osrelease")
	major, _, _ := strings.Cut(value, ".")
	n, _ := strconv.ParseInt(major, 10, 64)
	switch true {
	case n >= 22:
		return 408
	default:
		// from darwin-xnu/bsd/netinet/in_pcblist.c:get_pcblist_n
		// size/offset are round up (aligned) to 8 bytes in darwin
		// rup8(sizeof(xinpcb_n)) + rup8(sizeof(xsocket_n)) +
		// 2 * rup8(sizeof(xsockbuf_n)) + rup8(sizeof(xsockstat_n))
		return 384
	}
}()

func findProcessName(network string, ip netip.Addr, port int, identity *processIdentity) (uint32, string, error) {
	var spath string
	switch network {
	case TCP:
		spath = "net.inet.tcp.pcblist_n"
	case UDP:
		spath = "net.inet.udp.pcblist_n"
	default:
		return 0, "", ErrInvalidNetwork
	}

	isIPv4 := ip.Is4()

	value, err := unix.SysctlRaw(spath)
	if err != nil {
		return 0, "", err
	}

	buf := value
	itemSize := structSize
	if network == TCP {
		// rup8(sizeof(xtcpcb_n))
		itemSize += 208
	}

	var candidates socketCandidates
	var selected, fallbackUDPPID uint32
	matched := false
	// skip the first xinpgen(24 bytes) block
	for i := 24; i+itemSize <= len(buf); i += itemSize {
		// offset of xinpcb_n and xsocket_n
		inp, so := i, i+104

		srcPort := binary.BigEndian.Uint16(buf[inp+18 : inp+20])
		if uint16(port) != srcPort {
			continue
		}

		// xinpcb_n.inp_vflag
		flag := buf[inp+44]

		var (
			srcIP     netip.Addr
			srcIsIPv4 bool
		)
		switch {
		case flag&0x1 > 0 && isIPv4:
			// ipv4
			srcIP, _ = netip.AddrFromSlice(buf[inp+76 : inp+80])
			srcIsIPv4 = true
		case flag&0x2 > 0 && !isIPv4:
			// ipv6
			srcIP, _ = netip.AddrFromSlice(buf[inp+64 : inp+80])
		default:
			continue
		}
		srcIP = srcIP.Unmap()

		if ip == srcIP {
			// xsocket_n.so_last_pid
			pid := readNativeUint32(buf[so+68 : so+72])
			candidates.add(pid)
			if !matched {
				selected, matched = pid, true
			}
			if identity == nil || candidates.conflict {
				break
			}
		}

		// udp packet connection may be not equal with srcIP
		if network == UDP && srcIP.IsUnspecified() && isIPv4 == srcIsIPv4 {
			fallbackUDPPID = readNativeUint32(buf[so+68 : so+72])
			candidates.add(fallbackUDPPID)
		}
	}

	if matched {
		pp, err := getExecPathFromPID(selected, candidates.confirmed(selected, identity))
		return 0, pp, err
	}
	if fallbackUDPPID != 0 {
		identity = candidates.confirmed(fallbackUDPPID, identity)
		if path, err := getExecPathFromPID(fallbackUDPPID, identity); err == nil && path != "" {
			return 0, path, nil
		}
	}

	return 0, "", ErrNotFound
}

func getExecPathFromPID(pid uint32, identity *processIdentity) (string, error) {
	// Query only the selected socket, including the wildcard UDP fallback.
	if identity != nil && runtime.GOOS == "darwin" && pid != 0 {
		identity.pid = pid
		if info, err := unix.SysctlKinfoProc("kern.proc.pid", int(pid)); err == nil && info.Proc.P_pid == int32(pid) {
			if info.Eproc.Ppid > 0 {
				identity.parentPID = uint32(info.Eproc.Ppid)
			}
			if start := info.Proc.P_starttime; start.Sec > 0 {
				identity.startTime = start.Nano() / int64(time.Millisecond)
			}
		}
	}

	path, err := getExecPathFromProcInfo(pid)
	if err == nil && path != "" {
		return path, nil
	}

	// proc_pidpath resolves the path from the process's vnode, which fails
	// once the running binary has been replaced and unlinked (e.g. by a
	// self-updater). KERN_PROCARGS2 still holds the path the process was
	// started with, so use it as a fallback.
	if fallback, ferr := getExecPathFromProcArgs(pid); ferr == nil && fallback != "" {
		return fallback, nil
	}

	return path, err
}

func getExecPathFromProcInfo(pid uint32) (string, error) {
	buf := make([]byte, procpidpathinfosize)
	_, _, errno := syscall.Syscall6(
		syscall.SYS_PROC_INFO,
		proccallnumpidinfo,
		uintptr(pid),
		procpidpathinfo,
		0,
		uintptr(unsafe.Pointer(&buf[0])),
		procpidpathinfosize)
	if errno != 0 {
		return "", errno
	}

	return unix.ByteSliceToString(buf), nil
}

func getExecPathFromProcArgs(pid uint32) (string, error) {
	buf, err := unix.SysctlRaw("kern.procargs2", int(pid))
	if err != nil {
		return "", err
	}
	return parseProcArgsExecPath(buf)
}

// parseProcArgsExecPath extracts exec_path from a KERN_PROCARGS2 buffer,
// which starts with an int32 argc followed by the NUL-terminated exec_path.
func parseProcArgsExecPath(buf []byte) (string, error) {
	if len(buf) <= 4 {
		return "", ErrNotFound
	}
	buf = buf[4:]
	end := 0
	for end < len(buf) && buf[end] != 0 {
		end++
	}
	if end == 0 {
		return "", ErrNotFound
	}
	return string(buf[:end]), nil
}

func readNativeUint32(b []byte) uint32 {
	return *(*uint32)(unsafe.Pointer(&b[0]))
}
