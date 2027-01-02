package process

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

// TestSocketOwnerConflict models GetExtendedUdpTable in both row orders.
// Existing rules use the first row, but conflicting PIDs cannot be published.
func TestSocketOwnerConflict(t *testing.T) {
	s := newSearcher(true, false)
	ip := netip.MustParseAddr("127.0.0.1")
	table := make([]byte, 4+2*s.itemSize)
	binary.LittleEndian.PutUint32(table, 2)
	row := func(i int, addr netip.Addr, port uint16, pid uint32) {
		b := table[4+i*s.itemSize:]
		copy(b[s.ip:], addr.AsSlice())
		binary.BigEndian.PutUint16(b[s.port:], port)
		binary.LittleEndian.PutUint32(b[s.pid:], pid)
	}
	for _, wildcard := range []int{0, 1} {
		row(wildcard, netip.IPv4Unspecified(), 5000, 100)
		row(1-wildcard, ip, 5000, 200)
		var candidates socketCandidates
		pid, err := s.Search(table, ip, 5000, &candidates)
		if err != nil || pid != []uint32{100, 200}[wildcard] || candidates.confirmed(pid, &processIdentity{}) != nil {
			t.Fatalf("wildcard row %d: pid=%d candidates=%+v err=%v", wildcard, pid, candidates, err)
		}
	}
	row(0, ip, 5000, 200)
	row(1, ip, 5001, 100)
	var candidates socketCandidates
	pid, err := s.Search(table, ip, 5000, &candidates)
	if err != nil || pid != 200 || candidates.confirmed(pid, &processIdentity{}) == nil {
		t.Fatalf("unrelated port invalidated the owner: %d, %v", pid, err)
	}
}
