package statistic

import (
	"bytes"
	"encoding/json"
	"net"
	"sync"
	"testing"

	C "github.com/metacubex/mihomo/constant"
)

// peerPacketConn supplies deterministic packet endpoints without network I/O.
type peerPacketConn struct {
	C.PacketConn
	from     net.Addr
	writeErr error
}

func (c *peerPacketConn) Chains() C.Chain           { return nil }
func (c *peerPacketConn) ProviderChains() C.Chain   { return nil }
func (c *peerPacketConn) RemoteDestination() string { return "" }

func (c *peerPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	return len(p), c.writeErr
}

func (c *peerPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	return len(p), c.from, nil
}

func (c *peerPacketConn) WaitReadFrom() ([]byte, func(), net.Addr, error) {
	return []byte{1, 2}, nil, c.from, nil
}

// TestTCPTrackerJSON keeps the UDP-specific marker out of TCP snapshots.
func TestTCPTrackerJSON(t *testing.T) {
	info := &TrackerInfo{Metadata: &C.Metadata{NetWork: C.TCP}}
	data, err := json.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(`"udpMultiplePeers"`)) {
		t.Fatalf("unexpected UDP flag: %s", data)
	}
}

// TestUDPMultiplePeers verifies the flag on the same snapshots used by HTTP and WebSocket.
func TestUDPMultiplePeers(t *testing.T) {
	manager := &Manager{}
	conn := &peerPacketConn{}
	metadata := &C.Metadata{NetWork: C.UDP, Host: "stun.example", DstPort: 3478}
	tracker := NewUDPTracker(conn, manager, metadata, nil, 0, 0, true)
	check := func(multiple bool, up, down int64) {
		t.Helper()
		data, err := json.Marshal(manager.Snapshot())
		if err != nil {
			t.Fatal(err)
		}
		var snapshot struct {
			Connections []struct {
				UDPMultiplePeers *bool `json:"udpMultiplePeers"`
				Upload, Download int64
			}
		}
		if err := json.Unmarshal(data, &snapshot); err != nil || len(snapshot.Connections) != 1 {
			t.Fatalf("invalid snapshot: %s (%v)", data, err)
		}
		c := snapshot.Connections[0]
		if c.UDPMultiplePeers == nil || *c.UDPMultiplePeers != multiple || c.Upload != up || c.Download != down {
			t.Fatalf("unexpected snapshot: %s", data)
		}
	}

	first := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 3478}
	_, _ = tracker.WriteTo([]byte{1}, first)
	conn.from = &net.UDPAddr{IP: first.IP.To4(), Port: first.Port}
	_, _, _ = tracker.ReadFrom(make([]byte, 3))
	check(false, 1, 3)

	conn.from = &net.UDPAddr{IP: first.IP, Port: 16015}
	_, _, _, _ = tracker.WaitReadFrom()
	check(true, 1, 5)
	_, _ = tracker.WriteTo([]byte{2}, first)
	check(true, 2, 5)
	if metadata.Host != "stun.example" || metadata.DstPort != 3478 {
		t.Fatal("original destination changed")
	}
}

// TestPeerObservation ignores missing endpoints and distinguishes same-port IPv6 peers.
func TestPeerObservation(t *testing.T) {
	tracker := NewUDPTracker(&peerPacketConn{}, &Manager{}, &C.Metadata{}, nil, 0, 0, false)
	for _, addr := range []net.Addr{nil, (*net.UDPAddr)(nil), &net.TCPAddr{}, &net.UDPAddr{Port: 53}} {
		tracker.observePeer(addr)
	}
	first := &net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 53}
	second := &net.UDPAddr{IP: net.ParseIP("2001:db8::2"), Port: 53}
	_, _ = tracker.WriteTo([]byte{1}, first)
	_, _ = tracker.WriteTo(nil, second)
	if tracker.UDPMultiplePeers.Load() {
		t.Fatal("marked multiple peers without a second payload")
	}
	_, _ = tracker.WriteTo([]byte{2}, second)
	if !tracker.UDPMultiplePeers.Load() {
		t.Fatal("missed second destination")
	}
}

// TestUnconfirmedUDPPeers covers adapters that return the payload length
// together with a write error, and placeholder addresses used by outbounds.
func TestUnconfirmedUDPPeers(t *testing.T) {
	conn := &peerPacketConn{}
	tracker := NewUDPTracker(conn, &Manager{}, &C.Metadata{}, nil, 0, 0, false)
	a := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 3478}
	b := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 2), Port: 3478}
	write := func(addr net.Addr, err error) {
		t.Helper()
		conn.writeErr = err
		if n, got := tracker.WriteTo([]byte{1}, addr); n != 1 || got != err {
			t.Fatalf("changed write result: %d, %v", n, got)
		}
	}
	write(b, net.ErrClosed)
	write(a, nil)
	write(&net.UDPAddr{IP: net.IPv4zero, Port: 3478}, nil)
	write(&net.UDPAddr{IP: net.IPv6unspecified, Port: 3478}, nil)
	write(b, net.ErrClosed)
	if tracker.UDPMultiplePeers.Load() || tracker.UploadTotal.Load() != 5 {
		t.Fatalf("unconfirmed peer or changed accounting: %v, %d", tracker.UDPMultiplePeers.Load(), tracker.UploadTotal.Load())
	}
	write(b, nil)
	if !tracker.UDPMultiplePeers.Load() {
		t.Fatal("missed successful retry to a second peer")
	}
}

// TestConcurrentUDPPeers exercises concurrent first reads, writes and snapshots.
func TestConcurrentUDPPeers(t *testing.T) {
	manager := &Manager{}
	conn := &peerPacketConn{from: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 53}}
	tracker := NewUDPTracker(conn, manager, &C.Metadata{}, nil, 0, 0, true)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _, _ = tracker.ReadFrom([]byte{1})
	}()
	go func() {
		defer wg.Done()
		_, _ = tracker.WriteTo([]byte{2}, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 2), Port: 53})
	}()
	if _, err := json.Marshal(manager.Snapshot()); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if !tracker.UDPMultiplePeers.Load() {
		t.Fatal("missed concurrent peers")
	}
}
