package process

import (
	"errors"
	"net/netip"
	"path/filepath"

	C "github.com/metacubex/mihomo/constant"
)

var (
	ErrInvalidNetwork     = errors.New("invalid network")
	ErrPlatformNotSupport = errors.New("not support on this platform")
	ErrNotFound           = errors.New("process not found")
)

const (
	TCP = "tcp"
	UDP = "udp"
)

// processIdentity holds the optional details collected during one socket lookup.
type processIdentity struct {
	pid       uint32
	parentPID uint32
	startTime int64 // Unix milliseconds
}

// FindProcess populates the connection metadata without a second socket lookup.
func FindProcess(metadata *C.Metadata) error {
	var identity processIdentity
	uid, path, err := findProcessName(metadata.NetWork.String(), metadata.SrcIP, int(metadata.SrcPort), &identity)
	// The socket owner can be known even when access to its path is denied.
	metadata.PID = identity.pid
	metadata.ParentPID = identity.parentPID
	metadata.ProcessStartTime = identity.startTime
	if err != nil {
		return err
	}
	metadata.Uid = uid
	metadata.ProcessPath = path
	metadata.Process = filepath.Base(path)
	return nil
}

// FindProcessName looks up just the UID and executable path for existing callers.
func FindProcessName(network string, srcIP netip.Addr, srcPort int) (uint32, string, error) {
	return findProcessName(network, srcIP, srcPort, nil)
}

// PackageNameResolver
// never change type traits because it's used in CMFA
type PackageNameResolver func(metadata *C.Metadata) (string, error)

// DefaultPackageNameResolver
// never change type traits because it's used in CMFA
var DefaultPackageNameResolver PackageNameResolver

func FindPackageName(metadata *C.Metadata) (string, error) {
	if resolver := DefaultPackageNameResolver; resolver != nil {
		return resolver(metadata)
	}
	return "", ErrPlatformNotSupport
}
