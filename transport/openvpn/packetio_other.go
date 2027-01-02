//go:build !unix && !windows

package openvpn

func terminalSocketError(error) bool {
	return false
}
