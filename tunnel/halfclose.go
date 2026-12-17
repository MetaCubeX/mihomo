package tunnel

import (
	"sync/atomic"
	"time"
)

type tcpHalfCloseTimeout struct {
	client time.Duration
	server time.Duration
}

var halfCloseTimeout atomic.Pointer[tcpHalfCloseTimeout]

// SetTCPHalfCloseTimeout applies idle allowances to newly established relays.
func SetTCPHalfCloseTimeout(client, server time.Duration) {
	if client < 0 {
		client = 0
	}
	if server < 0 {
		server = 0
	}
	halfCloseTimeout.Store(&tcpHalfCloseTimeout{client: client, server: server})
}

// TCPHalfCloseTimeout returns the idle allowances after client and server EOF.
func TCPHalfCloseTimeout() (client, server time.Duration) {
	if timeout := halfCloseTimeout.Load(); timeout != nil {
		return timeout.client, timeout.server
	}
	return 0, 0
}
