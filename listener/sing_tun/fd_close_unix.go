//go:build unix

package sing_tun

import "golang.org/x/sys/unix"

// closeSuppliedTunFD closes an externally supplied TUN descriptor once when
// New fails before transferring ownership to l.tunIf.
func closeSuppliedTunFD(fd int) {
	if fd > 0 {
		_ = unix.Close(fd)
	}
}
