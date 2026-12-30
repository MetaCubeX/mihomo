// Synthetic NAT lifecycle regression. No network writes.
package tproxy

import (
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/metacubex/mihomo/component/nat"
	C "github.com/metacubex/mihomo/constant"
)

type inertSender struct {
	C.PacketSender
	id int
}

func TestAssociationLifecycle(t *testing.T) {
	type slot struct {
		key    string
		sender *inertSender
		conn   *net.UDPConn
		lock   *sync.Cond
	}
	const perFamily = 32
	const contention = 8
	table := nat.New()
	var slots []slot
	var made atomic.Int32
	const sharedPeer = "[2001:db8:eeee::1]:7700" // the same remote tag in every bucket
	// All traffic within one class must retain the original multi-target association.
	for _, family := range probePairs {
		for n := 0; n < perFamily; n++ {
			source := netip.AddrPortFrom(netip.MustParseAddr(family[0]), uint16(30000+n))
			for _, port := range []uint16{53, 443} {
				key := association(t, source, netip.AddrPortFrom(netip.MustParseAddr(family[1]), port))
				alternate := port
				if alternate != 53 {
					alternate = 3478
				}
				if association(t, source, netip.AddrPortFrom(netip.MustParseAddr(family[2]), alternate)) != key {
					t.Fatal("different key within one class")
				}
				slots = append(slots, slot{key: key, sender: &inertSender{id: len(slots)}, conn: new(net.UDPConn)})
			}
		}
	}
	// The two logical senders for an endpoint may intentionally collide
	// on the pristine build. Keep this count separate from general failures.
	aliases := 0
	for i := 0; i < len(slots); i += 2 {
		if slots[i].key == slots[i+1].key {
			aliases++
		}
	}
	t.Logf("sources=%d logical_senders=%d cross_class_aliases=%d", perFamily*2, len(slots), aliases)
	if aliases != 0 {
		t.Fatal("class alias before table population")
	}
	for pass := 0; pass < 2; pass++ {
		var wg sync.WaitGroup
		start := make(chan struct{})
		var bad atomic.Int32
		for worker := 0; worker < contention; worker++ {
			wg.Add(1)
			go func(shift int) {
				defer wg.Done()
				<-start
				for j := 0; j < len(slots); j++ {
					s := slots[(j+shift)%len(slots)]
					got, _ := table.GetOrCreate(s.key, func() C.PacketSender { made.Add(1); return s.sender })
					if got != s.sender || !table.AddForLocalConn(s.key, sharedPeer, s.conn) {
						bad.Add(1)
						continue
					}
					lock, _ := table.GetOrCreateLockForLocalConn(s.key, sharedPeer)
					if lock == nil || table.GetForLocalConn(s.key, sharedPeer) != s.conn {
						bad.Add(1)
					}
				}
			}(worker)
		}
		close(start)
		wg.Wait()
		if bad.Load() != 0 || int(made.Load()) != (pass+1)*len(slots) {
			t.Fatalf("bad reads=%d constructed=%d", bad.Load(), made.Load())
		}
		locks := map[*sync.Cond]bool{}
		for i := range slots {
			s := &slots[i]
			cur, loaded := table.GetOrCreateLockForLocalConn(s.key, sharedPeer)
			if !loaded || cur == nil || locks[cur] || s.lock == cur {
				t.Fatal("shared or stale peer lock")
			}
			locks[cur] = true
			s.lock = cur
		}
		for i := 0; i < len(slots); i += 2 {
			a, b := slots[i+pass], slots[i+1-pass]
			table.DeleteLockForLocalConn(a.key, sharedPeer)
			table.DeleteForLocalConn(a.key, sharedPeer)
			table.Delete(a.key)
			if table.GetForLocalConn(a.key, sharedPeer) != nil || table.AddForLocalConn(a.key, sharedPeer, a.conn) {
				t.Fatal("deleted slot accepted a local socket")
			}
			if lock, loaded := table.GetOrCreateLockForLocalConn(a.key, sharedPeer); lock != nil || loaded {
				t.Fatal("orphan lock")
			}
			got, loaded := table.GetOrCreate(b.key, func() C.PacketSender { return nil })
			lock, retained := table.GetOrCreateLockForLocalConn(b.key, sharedPeer)
			if !loaded || !retained || got != b.sender || lock != b.lock || table.GetForLocalConn(b.key, sharedPeer) != b.conn {
				t.Fatal("sibling changed")
			}
			table.Delete(b.key)
			if table.GetForLocalConn(b.key, sharedPeer) != nil {
				t.Fatal("sibling still present")
			}
		}
	}
	t.Logf("lookups=%d created=%d sibling_checks=%d", contention*len(slots)*2, made.Load(), len(slots))
}
