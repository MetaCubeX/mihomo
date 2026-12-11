//go:build !windows

package dialer

import "net"

// setTCPSocketBufferToDialer is intentionally a no-op on non-Windows platforms
// so native kernel TCP auto-tuning (e.g. Linux DRS) is never disabled.
func setTCPSocketBufferToDialer(_ *net.Dialer) {}
