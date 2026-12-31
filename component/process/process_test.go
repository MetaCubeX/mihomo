//go:build windows || (darwin && !ios) || (linux && !android)

package process

import (
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
)

// TestSocketIdentity checks the owner of live loopback sockets against the
// current process, including the original name-only lookup.
func TestSocketIdentity(t *testing.T) {
	ip := netip.MustParseAddr("127.0.0.1")
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	tcp, err := net.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	peer, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip.AsSlice()})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	if _, err := udp.WriteTo([]byte{1}, udp.LocalAddr()); err != nil {
		t.Fatal(err)
	}

	// An unconnected UDP socket can be bound to all interfaces while the
	// intercepted packet carries a concrete local source address.
	wild, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
	if err != nil {
		t.Fatal(err)
	}
	defer wild.Close()
	if _, err := wild.WriteTo([]byte{1}, udp.LocalAddr()); err != nil {
		t.Fatal(err)
	}

	var start int64
	for _, metadata := range []*C.Metadata{
		{NetWork: C.TCP, SrcIP: ip, SrcPort: uint16(tcp.LocalAddr().(*net.TCPAddr).Port)},
		{NetWork: C.UDP, SrcIP: ip, SrcPort: uint16(udp.LocalAddr().(*net.UDPAddr).Port)},
		{NetWork: C.UDP, SrcIP: ip, SrcPort: uint16(wild.LocalAddr().(*net.UDPAddr).Port)},
	} {
		uid, path, err := FindProcessName(metadata.NetWork.String(), ip, int(metadata.SrcPort))
		if err != nil {
			t.Fatalf("%s: %v", metadata.NetWork, err)
		}
		if err := FindProcess(metadata); err != nil {
			t.Fatal(err)
		}
		if metadata.Uid != uid || metadata.ProcessPath != path || metadata.Process != filepath.Base(path) {
			t.Fatalf("%s: inconsistent process name or UID", metadata.NetWork)
		}
		if metadata.PID != uint32(os.Getpid()) || metadata.ParentPID != uint32(os.Getppid()) {
			t.Fatalf("%s: got PID %d and parent PID %d, want %d and %d", metadata.NetWork, metadata.PID, metadata.ParentPID, os.Getpid(), os.Getppid())
		}
		got := metadata.ProcessStartTime
		if got < time.Now().Add(-time.Minute).UnixMilli() || got > time.Now().Add(time.Second).UnixMilli() || (start != 0 && start != got) {
			t.Fatalf("%s: unexpected process start time %d (previous %d)", metadata.NetWork, got, start)
		}
		start = got
	}
}

// TestIdentityCandidates keeps routing results separate from optional
// identity fields, including when a later lookup reuses the same metadata.
func TestIdentityCandidates(t *testing.T) {
	identity := processIdentity{pid: 42, parentPID: 7, startTime: 1234}
	var candidates socketCandidates
	for _, id := range []uint32{42, 42} {
		candidates.add(id)
	}
	if candidates.confirmed(42, &identity) != &identity || candidates.confirmed(7, &identity) != nil {
		t.Fatal("only the selected owner should be confirmed")
	}
	candidates.add(7)
	candidates.add(42)
	if candidates.confirmed(42, &identity) != nil {
		t.Fatal("conflicting candidates must remain ambiguous")
	}
	metadata := &C.Metadata{Process: "helper"}
	identity.publish(metadata, 1234)
	if metadata.PID != 42 || metadata.ParentPID != 7 || metadata.ProcessStartTime != 1234 {
		t.Fatal("dropped valid process details")
	}
	identity.publish(metadata, 1233)
	if metadata.PID != 0 || metadata.ParentPID != 0 || metadata.ProcessStartTime != 0 || metadata.Process != "helper" {
		t.Fatal("a newer process must not supply identity for an older socket lookup")
	}
}

// TestIdentityJSON checks the flat wire format and omission of unknown values.
func TestIdentityJSON(t *testing.T) {
	var metadata C.Metadata
	for _, known := range []bool{false, true} {
		if known {
			metadata.PID, metadata.ParentPID, metadata.ProcessStartTime = 42, 7, 1700000000123
		}
		data, err := json.Marshal(metadata)
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(data, &fields); err != nil {
			t.Fatal(err)
		}
		for key, want := range map[string]string{"pid": "42", "parentPid": "7", "processStartTime": "1700000000123"} {
			if got, ok := fields[key]; ok != known || (ok && string(got) != want) {
				t.Fatalf("known=%t: unexpected %s: %s", known, key, got)
			}
		}
	}
}
