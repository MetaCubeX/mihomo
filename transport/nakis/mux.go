package nakis

import (
	"crypto/rand"
	"math/big"
	"sync"
	"sync/atomic"
	"time"
)

type jitterMux struct {
	jitter time.Duration
	send   func([]byte) error

	mu     sync.Mutex
	cond   *sync.Cond
	q      [][]byte
	size   int
	closed bool
	failed atomic.Bool
	stop   chan struct{}
	done   chan struct{}
}

func newJitterMux(jitter time.Duration, send func([]byte) error) *jitterMux {
	m := &jitterMux{jitter: jitter, send: send, stop: make(chan struct{}), done: make(chan struct{})}
	m.cond = sync.NewCond(&m.mu)
	go m.run()
	return m
}

func (m *jitterMux) push(rec []byte) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.failed.Load() || m.size+len(rec) > udpQueueMax {
		return false
	}
	cp := GetBuf(len(rec))
	copy(cp, rec)
	m.q = append(m.q, cp)
	m.size += len(rec)
	m.cond.Signal()
	return true
}

func (m *jitterMux) nap() {
	t := time.NewTimer(time.Duration(randInt63n(int64(m.jitter))) + time.Microsecond)
	defer t.Stop()
	select {
	case <-t.C:
	case <-m.stop:
	}
}

func (m *jitterMux) take() []byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.q) == 0 {
		return nil
	}
	var out []byte
	i := 0
	for i < len(m.q) && (i == 0 || len(out)+len(m.q[i]) <= udpBatchMax) {
		out = append(out, m.q[i]...)
		m.size -= len(m.q[i])
		PutBuf(m.q[i])
		i++
	}
	m.q = m.q[:copy(m.q, m.q[i:])]
	return out
}

func (m *jitterMux) abandon() {
	m.failed.Store(true)
	m.mu.Lock()
	for _, p := range m.q {
		PutBuf(p)
	}
	m.q, m.size = nil, 0
	m.mu.Unlock()
}

func (m *jitterMux) run() {
	defer close(m.done)
	for {
		m.mu.Lock()
		for len(m.q) == 0 && !m.closed {
			m.cond.Wait()
		}
		empty := len(m.q) == 0
		m.mu.Unlock()
		if empty {
			return
		}
		if m.jitter > 0 {
			m.nap()
		}
		for {
			batch := m.take()
			if batch == nil {
				break
			}
			if err := m.send(batch); err != nil {
				m.abandon()
				return
			}
		}
	}
}

func (m *jitterMux) close() {
	m.mu.Lock()
	if !m.closed {
		m.closed = true
		close(m.stop)
	}
	m.cond.Broadcast()
	m.mu.Unlock()
	<-m.done
}

func randBelow(n int) int {
	if n <= 1 {
		return 0
	}
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return randIntN(n)
	}
	return int(v.Int64())
}

func sendWithPad(mc *Tunnel, payload []byte) error {
	wire := GetBuf(Headroom + len(payload))
	defer PutBuf(wire)
	copy(wire[Headroom:], payload)
	return mc.SendWirePad(wire, 4+randBelow(udpPadMax))
}
