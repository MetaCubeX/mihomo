package process

import (
	"errors"
	"net/netip"
	"path/filepath"
	"time"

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

// socketCandidates checks whether the existing name lookup selected a
// unique owner. The identifier is a PID on Windows and macOS, or a socket
// inode on Linux. Ambiguity must not change process-name routing.
type socketCandidates struct {
	first    uint32
	conflict bool
}

// Skip checking additional rows when a caller only needs a process name.
func newSocketCandidates(identity *processIdentity) *socketCandidates {
	if identity == nil {
		return nil
	}
	return &socketCandidates{}
}

// add records a matching row. Repeated rows for the same owner are harmless.
func (c *socketCandidates) add(id uint32) {
	if id == 0 || (c.first != 0 && c.first != id) {
		c.conflict = true
	}
	if c.first == 0 {
		c.first = id
	}
}

// confirmed returns nil to skip collecting identity for an uncertain match.
func (c *socketCandidates) confirmed(id uint32, identity *processIdentity) *processIdentity {
	if c == nil || id == 0 || c.conflict || c.first != id {
		return nil
	}
	return identity
}

// publish rejects a process created after the socket lookup began. The OS
// may have recycled the PID before we could query its details.
func (p processIdentity) publish(metadata *C.Metadata, lookupStart int64) {
	if p.startTime > lookupStart {
		p = processIdentity{}
	}
	metadata.PID = p.pid
	metadata.ParentPID = p.parentPID
	metadata.ProcessStartTime = p.startTime
}

// FindProcess populates the connection metadata without a second socket lookup.
func FindProcess(metadata *C.Metadata) error {
	var identity processIdentity
	lookupStart := time.Now().UnixMilli()
	uid, path, err := findProcessName(metadata.NetWork.String(), metadata.SrcIP, int(metadata.SrcPort), &identity)
	// The socket owner can be known even when access to its path is denied.
	identity.publish(metadata, lookupStart)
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
