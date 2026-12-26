//go:build !linux

package runtime

import (
	"net"
	"syscall"
)

func tuneConn(c net.Conn) {}

func congestion(string) func(string, string, syscall.RawConn) error { return nil }
