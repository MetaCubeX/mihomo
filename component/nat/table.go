package nat

import (
	"net"
	"sync"
	"time"

	"github.com/metacubex/mihomo/common/xsync"
	C "github.com/metacubex/mihomo/constant"
)

type Table struct {
	mapping xsync.Map[string, *entry]
}

type entry struct {
	PacketSender C.PacketSender
	mu           sync.Mutex
	peers        map[string]*localPeer
	sweep        *time.Timer
	closed       bool
	LocalLockMap xsync.Map[string, *sync.Cond]
}

func (t *Table) GetOrCreate(key string, maker func() C.PacketSender) (C.PacketSender, bool) {
	item, loaded := t.mapping.LoadOrStoreFn(key, func() *entry {
		return &entry{
			PacketSender: maker(),
		}
	})
	return item.PacketSender, loaded
}

// One source can keep its NAT mapping alive while cycling through many
// destinations. Bound the lifetime of each transparent reply socket separately.
const localPeerIdle = time.Minute

type localPeer struct {
	conn *net.UDPConn
	used time.Time
}

func (e *entry) expirePeers() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return
	}
	now := time.Now()
	for key, peer := range e.peers {
		if now.Sub(peer.used) >= localPeerIdle {
			delete(e.peers, key)
			_ = peer.conn.Close()
		}
	}
	if len(e.peers) == 0 {
		e.peers = nil
		e.sweep = nil
		return
	}
	e.sweep.Reset(localPeerIdle)
}

func (t *Table) Delete(key string) {
	e, ok := t.mapping.LoadAndDelete(key)
	if !ok {
		return
	}
	e.mu.Lock()
	e.closed = true
	if e.sweep != nil {
		e.sweep.Stop()
	}
	peers := e.peers
	e.peers = nil
	e.mu.Unlock()
	for _, peer := range peers {
		_ = peer.conn.Close()
	}
}

// GetForLocalConn records traffic in either direction.
func (t *Table) GetForLocalConn(lAddr, rAddr string) *net.UDPConn {
	e, ok := t.getEntry(lAddr)
	if !ok {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if peer := e.peers[rAddr]; peer != nil {
		peer.used = time.Now()
		return peer.conn
	}
	return nil
}

func (t *Table) AddForLocalConn(lAddr, rAddr string, conn *net.UDPConn) bool {
	e, ok := t.getEntry(lAddr)
	if !ok {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed || e.peers[rAddr] != nil {
		return false
	}
	if e.peers == nil {
		e.peers = make(map[string]*localPeer)
		e.sweep = time.AfterFunc(localPeerIdle, e.expirePeers)
	}
	e.peers[rAddr] = &localPeer{conn: conn, used: time.Now()}
	return true
}

func (t *Table) RangeForLocalConn(lAddr string, f func(key string, value *net.UDPConn) bool) {
	e, ok := t.getEntry(lAddr)
	if !ok {
		return
	}
	e.mu.Lock()
	peers := make(map[string]*net.UDPConn, len(e.peers))
	for k, v := range e.peers {
		peers[k] = v.conn
	}
	e.mu.Unlock()
	for k, c := range peers {
		if !f(k, c) {
			break
		}
	}
}

func (t *Table) GetOrCreateLockForLocalConn(lAddr, key string) (*sync.Cond, bool) {
	entry, loaded := t.getEntry(lAddr)
	if !loaded {
		return nil, false
	}
	item, loaded := entry.LocalLockMap.LoadOrStoreFn(key, makeLock)
	return item, loaded
}

func (t *Table) DeleteForLocalConn(lAddr, key string) {
	entry, loaded := t.getEntry(lAddr)
	if !loaded {
		return
	}
	entry.mu.Lock()
	delete(entry.peers, key)
	entry.mu.Unlock()
}

func (t *Table) DeleteLockForLocalConn(lAddr, key string) {
	entry, loaded := t.getEntry(lAddr)
	if !loaded {
		return
	}
	entry.LocalLockMap.Delete(key)
}

func (t *Table) getEntry(key string) (*entry, bool) {
	return t.mapping.Load(key)
}

func makeLock() *sync.Cond {
	return sync.NewCond(&sync.Mutex{})
}

// New return *Cache
func New() *Table {
	return &Table{}
}
