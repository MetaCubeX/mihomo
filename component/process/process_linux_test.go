package process

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"unsafe"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// TestSocketSelection distinguishes the legacy name fallback from evidence
// that a particular socket owns the requested endpoint.
func TestSocketSelection(t *testing.T) {
	ip := netip.MustParseAddr("127.0.0.1")
	row := func(addr netip.Addr, port uint16, inode uint32) netlink.Message {
		data := make([]byte, inetDiagResponseSize)
		r := (*inetDiagResponse)(unsafe.Pointer(&data[0]))
		r.Family, r.INode = unix.AF_INET, inode
		copy(r.Src[:], addr.AsSlice())
		binary.BigEndian.PutUint16(r.SrcPort[:], port)
		return netlink.Message{Data: data}
	}
	exact := row(ip, 5000, 42)
	other := row(ip, 5001, 43)
	wild := row(netip.IPv4Unspecified(), 5000, 44)
	for _, tc := range []struct {
		network   string
		rows      []netlink.Message
		inode     uint32
		confirmed bool
	}{
		{UDP, []netlink.Message{other}, 43, false},
		{UDP, []netlink.Message{wild}, 44, true},
		{TCP, []netlink.Message{wild}, 44, false},
		{UDP, []netlink.Message{exact, other}, 42, true},
		{UDP, []netlink.Message{wild, exact}, 42, false},
		{UDP, []netlink.Message{exact, wild}, 42, false},
		{TCP, []netlink.Message{exact, row(ip, 5000, 45)}, 42, false},
	} {
		var candidates socketCandidates
		_, inode, err := selectSocket(tc.rows, tc.network, ip, 5000, &candidates)
		ok := candidates.confirmed(inode, &processIdentity{}) != nil
		if err != nil || inode != tc.inode || ok != tc.confirmed {
			t.Fatalf("%s: inode=%d, confirmed=%t, err=%v, want %d/%t", tc.network, inode, ok, err, tc.inode, tc.confirmed)
		}
	}
}

// TestReadProcStat covers unusual comm values and independently missing fields.
func TestReadProcStat(t *testing.T) {
	const prefix = "123 (a ) name\n) S 456 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 "
	var identity processIdentity
	identity.readProcStat(prefix + "100 0 0")
	if identity.parentPID != 456 || identity.startTime == 0 || identity.startTime != bootMillis+100000/ticksPerSecond {
		t.Fatalf("unexpected identity: %+v", identity)
	}
	identity = processIdentity{}
	identity.readProcStat(prefix + "bad")
	if identity.parentPID != 456 || identity.startTime != 0 {
		t.Fatalf("unexpected partial identity: %+v", identity)
	}
	for _, stat := range []string{"", "123 (truncated", "123 (name) S 456"} {
		var empty processIdentity
		empty.readProcStat(stat)
		if empty != (processIdentity{}) {
			t.Fatalf("unexpected identity for %q: %+v", stat, empty)
		}
	}
}
