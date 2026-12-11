package nakis

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

type purrPool struct {
	maxSize int
	maxAge  time.Duration
	maxUses int

	mu     sync.Mutex
	idle   []purrItem
	closed bool
}

type purrItem struct {
	tun     *Tunnel
	watch   *idleWatch
	expires time.Time
	uses    int
}

func newPurrPool(maxSize int, maxAge time.Duration, maxUses int) *purrPool {
	return &purrPool{maxSize: maxSize, maxAge: maxAge, maxUses: maxUses}
}

func (p *purrPool) take() (*Tunnel, int, bool) {
	var stale []*Tunnel
	defer func() {
		for _, tun := range stale {
			_ = tun.Close()
		}
	}()
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	for len(p.idle) > 0 {
		it := p.idle[len(p.idle)-1]
		p.idle = p.idle[:len(p.idle)-1]
		if now.Before(it.expires) && it.watch.Stop() {
			return it.tun, it.uses, true
		}
		stale = append(stale, it.tun)
	}
	return nil, 0, false
}

func (p *purrPool) put(tun *Tunnel, uses int) {
	if p.maxUses > 0 && uses >= p.maxUses {
		_ = tun.Close()
		return
	}
	p.mu.Lock()
	if p.closed || len(p.idle) >= p.maxSize {
		p.mu.Unlock()
		_ = tun.Close()
		return
	}
	p.idle = append(p.idle, purrItem{tun: tun, watch: tun.Watch(), expires: time.Now().Add(p.maxAge), uses: uses})
	p.mu.Unlock()
}

func (p *purrPool) sweep() {
	var stale []*Tunnel
	p.mu.Lock()
	now := time.Now()
	keep := p.idle[:0]
	for _, it := range p.idle {
		if now.Before(it.expires) && !it.watch.Dead() {
			keep = append(keep, it)
		} else {
			stale = append(stale, it.tun)
		}
	}
	for i := len(keep); i < len(p.idle); i++ {
		p.idle[i] = purrItem{}
	}
	p.idle = keep
	p.mu.Unlock()
	for _, tun := range stale {
		_ = tun.Close()
	}
}

func (p *purrPool) size() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.idle)
}

func (p *purrPool) closeAll() {
	p.mu.Lock()
	p.closed = true
	all := p.idle
	p.idle = nil
	p.mu.Unlock()
	for _, it := range all {
		_ = it.tun.Close()
	}
}

type idleWatch struct {
	c    net.Conn
	done chan struct{}
	dead atomic.Bool
}

func (t *Tunnel) Watch() *idleWatch {
	w := &idleWatch{c: t.Conn, done: make(chan struct{})}
	go func() {
		defer close(w.done)
		var one [1]byte
		if _, err := w.c.Read(one[:]); !isTimeout(err) {
			w.dead.Store(true)
		}
	}()
	return w
}

func (w *idleWatch) Dead() bool { return w.dead.Load() }

func (w *idleWatch) Stop() bool {
	_ = w.c.SetReadDeadline(time.Unix(1, 0))
	<-w.done
	_ = w.c.SetReadDeadline(time.Time{})
	return !w.dead.Load()
}

var errSkipped = errors.New("dial skipped")
