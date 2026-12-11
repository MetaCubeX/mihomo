//go:build windows

package openvpn

import (
	"errors"

	"golang.org/x/sys/windows"
)

func terminalSocketError(err error) bool {
	return errors.Is(err, windows.WSAEADDRNOTAVAIL) ||
		errors.Is(err, windows.WSAEBADF) ||
		errors.Is(err, windows.WSAENOTSOCK) ||
		errors.Is(err, windows.WSAENOTCONN) ||
		errors.Is(err, windows.WSAESHUTDOWN)
}
