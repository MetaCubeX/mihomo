//go:build !unix

package sing_tun

func closeSuppliedTunFD(_ int) {}
