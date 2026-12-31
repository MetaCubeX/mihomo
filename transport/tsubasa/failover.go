package tsubasa

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/metacubex/mihomo/common/contextutils"

	"golang.org/x/exp/slices"
)

// Start the next server while a silent one still has time to answer.
// The caller's deadline may be no longer than a single handshake.
const fallbackDelay = 200 * time.Millisecond

func (c *Client) firstSession(ctx context.Context) (*session, *clientPeer, error) {
	for backoff := fallbackDelay; ; backoff = min(2*backoff, 3200*time.Millisecond) {
		start := c.index
		result, _ := raceDials(ctx, len(c.peers), 1, func(ctx context.Context, i int) (*session, error) {
			return c.peers[(start+i)%len(c.peers)].establish(ctx, nil)
		}, (*session).discard)
		if result.err == nil {
			peer := c.peers[(start+result.index)%len(c.peers)]
			return result.value, peer, nil
		}
		if errors.Is(result.err, ErrNoStreams) || errors.Is(result.err, errVersion) {
			return nil, nil, result.err
		}
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, nil, ctx.Err()
		case <-timer.C:
		}
	}
}

type dialResult[T any] struct {
	value T
	index int
	err   error
}

// Start the first group together, then stagger the remaining candidates.
// The second result counts the attempts that took ownership of a socket.
// Wait for the losers to stop before the next dial can reuse their peer state.
func raceDials[T any](ctx context.Context, n, first int, dial func(context.Context, int) (T, error), discard func(T)) (dialResult[T], int) {
	if n == 1 {
		s, err := dial(ctx, 0)
		return dialResult[T]{s, 0, err}, 1
	}
	ctx, cancel := context.WithCancel(ctx)
	replies := make(chan dialResult[T], n)
	started, pending := 0, 0
	defer func() {
		cancel()
		for ; pending > 0; pending-- {
			if other := <-replies; other.err == nil {
				discard(other.value)
			}
		}
	}()

	timer := time.NewTimer(0)
	defer timer.Stop()
	var failure error
	for started < n || pending > 0 {
		select {
		case <-ctx.Done():
			return dialResult[T]{err: ctx.Err()}, started
		case <-timer.C:
			for end := min(n, max(started+1, first)); started < end; started++ {
				pending++
				go func(i int) {
					s, err := dial(ctx, i)
					replies <- dialResult[T]{s, i, err}
				}(started)
			}
			if started < n {
				timer.Reset(fallbackDelay)
			}
		case r := <-replies:
			pending--
			if r.err == nil {
				return r, started
			}
			if pending == 0 && started < n && timer.Stop() {
				timer.Reset(0)
			}
			// A capability mismatch on one server must not prevent
			// retrying another server that was temporarily unreachable.
			if failure == nil || errors.Is(failure, ErrNoStreams) || errors.Is(failure, errVersion) {
				failure = r.err
			}
		}
	}
	return dialResult[T]{err: failure}, started
}

// Unanswered keepalives alone do not change the client's exit.
func (s *session) sentIntoSilence(now time.Time) bool {
	last := s.plan.lastSent
	if s.plan.gone && now.Sub(last) < 2*time.Second {
		return true
	}
	for _, p := range s.paths {
		if p != nil && !p.probing.waiting.IsZero() && last.After(p.probing.waiting) {
			return true
		}
	}
	return false
}

func (p *clientPeer) reconnect(ctx context.Context, r *renewal) (*session, error) {
	for {
		s, err := p.establish(ctx, r)
		if err == nil || r.invited == nil || ctx.Err() != nil {
			return s, err
		}
		timer := time.NewTimer(r.invited.delay(time.Now()))
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

// Give the original server its last handshake time plus an answer interval.
// A peer restarting by invitation also gets the first handshake to itself.
func (p *clientPeer) replacement(ctx context.Context, r *renewal) (*session, *clientPeer, error) {
	if r.backup == nil {
		s, err := p.reconnect(ctx, r)
		return s, p, err
	}
	type result struct {
		session *session
		peer    *clientPeer
		err     error
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	replies := make(chan result, 2)
	go func() {
		s, err := p.reconnect(ctx, r)
		replies <- result{s, p, err}
	}()
	go func() {
		if r.invited != nil {
			timer := time.NewTimer(handshakeTimeout)
			select {
			case <-ctx.Done():
				timer.Stop()
				replies <- result{nil, r.backup, ctx.Err()}
				return
			case <-timer.C:
			}
		}
		s, err := r.backup.establish(ctx, nil)
		replies <- result{s, r.backup, err}
	}()
	first := <-replies
	if first.err != nil {
		second := <-replies
		return second.session, second.peer, second.err
	}
	if first.peer != p {
		timer := time.NewTimer(time.Until(r.grace))
		select {
		case second := <-replies:
			timer.Stop()
			if second.err == nil {
				first.session.discard()
				return second.session, p, nil
			}
			return first.session, first.peer, nil
		case <-timer.C:
		}
	}
	cancel()
	if other := <-replies; other.session != nil {
		other.session.discard()
	}
	return first.session, first.peer, nil
}

// Start with a fresh token if the server changed or the old session ended
// during the handshake. The caller owns old.mu and gate.
func (c *Client) replaceSession(old *session, peer *clientPeer, fresh *session) {
	old.shutdown(errSessionClosed)
	c.install(peer, fresh)
	c.pending.Add(1)
	go func() {
		defer c.pending.Done()
		old.releaseSockets()
		<-old.stopped
	}()
}

func (c *Client) acquire(ctx context.Context, change bool) error {
	// A settings change can interrupt an unanswered first handshake.
	// Other callers share that attempt and wait for its result.
	var starting <-chan context.CancelFunc
	if change {
		starting = c.starting
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-c.ctx.Done():
			return net.ErrClosed
		case cancel := <-starting:
			cancel()
			continue
		case c.gate <- struct{}{}:
		}
		break
	}
	if c.ctx.Err() != nil {
		<-c.gate
		return net.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		<-c.gate
		return err
	}
	return nil
}

// SwitchTo changes the active server only after a successful handshake.
// Index zero is the primary server.
func (c *Client) SwitchTo(ctx context.Context, index int) error {
	if err := c.acquire(ctx, true); err != nil {
		return err
	}
	defer func() { <-c.gate }()
	if index < 0 || index >= len(c.peers) {
		return fmt.Errorf("tsubasa: server index %d out of range", index)
	}
	if index == c.index {
		return nil
	}
	return c.switchLink(ctx, c.peers[index])
}

func (c *Client) switchLink(ctx context.Context, peer *clientPeer) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := contextutils.AfterFunc(c.ctx, cancel)
	defer stop()
	if err := c.initKeys(ctx); err != nil {
		return err
	}
	old := c.current
	// A reconfiguration starts with fresh path measurements. The one
	// alternate it can still rely on is where the old session began.
	// Use it for this handshake only, never when switching servers.
	also := peer.config.Also
	if old != nil && peer.index == c.index && peer.config.DialPath != nil {
		old.mu.Lock()
		began := addrPort(old.remote)
		old.mu.Unlock()
		if began.IsValid() && (len(peer.config.Ports) == 0 || slices.Contains(peer.config.Ports, began.Port())) && !slices.Contains(also, began) {
			peer.config.Also = append([]netip.AddrPort{began}, also...)
		}
	}
	fresh, err := peer.establish(ctx, nil)
	if peer.index == c.index {
		peer.config.Also = also
	}
	if err != nil {
		return err
	}
	if ctx.Err() != nil {
		fresh.discard()
		return ctx.Err()
	}
	if old == nil {
		c.install(peer, fresh)
		return nil
	}
	old.mu.Lock()
	defer old.mu.Unlock()
	if err := ctx.Err(); err != nil {
		fresh.discard()
		return err
	}
	fresh.config.Also = also
	if peer.index != c.index || old.closed != nil {
		c.replaceSession(old, peer, fresh)
	} else {
		c.current = nil
		c.clientPeer = peer
		c.current = old
		old.replaceLink(c, fresh, time.Now(), true)
	}
	return nil
}
