//go:build !windows

package sing_tun

import (
	tun "github.com/metacubex/sing-tun"
)

func (l *Listener) tunNew(options tun.Options) (tun.Tun, error) {
	return tun.New(options)
}
