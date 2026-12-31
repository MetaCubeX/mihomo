package tsubasa

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"
)

// Peer identifies one credential. Multiple passwords can share a username
// while a previous password is being retired.
type Peer struct {
	Username string
	Password string
	Refuse   string
}

func validateUsers(password string, users, refuse map[string]string, peers []Peer) error {
	if len(users)+len(peers) == 0 && password == "" {
		return errors.New("tsubasa: missing password")
	}
	const maxCredentials = 64
	if len(users)+len(peers) > maxCredentials {
		return fmt.Errorf("tsubasa: at most %d user credentials are supported", maxCredentials)
	}
	seen := map[string]bool{password: true}
	names := make(map[string]bool)
	check := func(name, secret string) error {
		if name == "" || secret == "" {
			return errors.New("tsubasa: empty user or password")
		}
		if seen[secret] {
			return errors.New("tsubasa: duplicate password")
		}
		seen[secret] = true
		names[name] = true
		return nil
	}
	for name, secret := range users {
		if err := check(name, secret); err != nil {
			return err
		}
	}
	for _, p := range peers {
		if err := check(p.Username, p.Password); err != nil {
			return err
		}
	}
	for name, reason := range refuse {
		if !names[name] || reason == "" {
			return fmt.Errorf("tsubasa: refuse requires a configured user and a reason for %q", name)
		}
	}
	return nil
}

// The shared password, when present, has no user name.
func (c *Conn) User() string {
	return c.identity.name
}

type userKeys struct {
	byPeer map[Peer]*credentials
	active map[*credentials]bool
}

func buildUsers(old *userKeys, users, refuse map[string]string, peers []Peer) *userKeys {
	n := len(users) + len(peers)
	if n == 0 {
		return nil
	}
	next := &userKeys{byPeer: make(map[Peer]*credentials, n), active: make(map[*credentials]bool, n)}
	add := func(p Peer) {
		if reason := refuse[p.Username]; reason != "" {
			p.Refuse = reason
		}
		var k *credentials
		if old != nil {
			k = old.byPeer[p]
		}
		if k == nil {
			k = derive(p.Password)
			k.name, k.refuse = p.Username, p.Refuse
		}
		next.byPeer[p] = k
		next.active[k] = p.Refuse == ""
	}
	for name, secret := range users {
		add(Peer{Username: name, Password: secret})
	}
	for _, p := range peers {
		add(p)
	}
	return next
}

// UpdateUsers preserves active streams and path measurements for unchanged
// credentials. Do the expensive key derivations before blocking new handshakes.
func (s *Server) UpdateUsers(users, refuse map[string]string, peers ...Peer) error {
	if err := validateUsers(s.config.Password, users, refuse, peers); err != nil {
		return err
	}
	s.usersMu.Lock()
	defer s.usersMu.Unlock()
	next := buildUsers(s.users.Load(), users, refuse, peers)
	s.handshakeMu.Lock()
	s.users.Store(next)
	for key, h := range s.handshakes {
		if !s.accepts(h.identity) {
			delete(s.handshakes, key)
		}
	}
	s.mu.RLock()
	var removed []*session
	for _, session := range s.sessions {
		if !s.accepts(session.identity) {
			removed = append(removed, session)
		}
	}
	s.mu.RUnlock()
	s.handshakeMu.Unlock()
	for _, session := range removed {
		session.close(net.ErrClosed)
	}
	return nil
}

func (s *Server) accepts(k *credentials) bool {
	if k == nil {
		return false
	}
	if k == s.keys {
		return true
	}
	users := s.users.Load()
	return users != nil && users.active[k]
}

func (s *Server) notifyRefusal(k *credentials, from net.Addr) {
	if s.config.OnRefuse != nil {
		s.config.OnRefuse(from, k.name, k.refuse)
	}
}

// The last working key doesn't need a search. In particular, established
// paths remain usable when the budget for new senders is exhausted.
func (e *endpoint) tryKeys(addr net.Addr, kind trialKind, try func(*credentials) bool) *credentials {
	from := addrPort(addr)
	known := e.known[from]
	if e.accepts(known) && try(known) {
		return known
	}
	if known == e.keys && e.users.Load() == nil {
		return nil
	}
	start := time.Now()
	if !e.trials.allow(kind, start) {
		return nil
	}
	found := e.searchKeys(from, known, try)
	if found == nil {
		e.trials.charge(kind, start, time.Now())
	}
	return found
}

func (e *endpoint) searchKeys(from netip.AddrPort, known *credentials, try func(*credentials) bool) (found *credentials) {
	if e.keys != nil && e.keys != known && try(e.keys) {
		found = e.keys
	} else if users := e.users.Load(); users != nil {
		for _, key := range users.byPeer {
			if key != known && try(key) {
				found = key
				break
			}
		}
	}
	if found == nil || found.refuse != "" {
		return found
	}
	if from.IsValid() {
		if e.known == nil {
			e.known = make(map[netip.AddrPort]*credentials)
		}
		if len(e.known) >= maxSessions*maxPaths {
			for oldest := range e.known {
				delete(e.known, oldest)
				break
			}
		}
		e.known[from] = found
	}
	return found
}

type trialKind uint8

const (
	trialRaw trialKind = iota
	trialMasked
	trialInitial
	trialKinds

	trialBurst = 25 * time.Millisecond
)

// Failed authentication shares a tenth of one CPU across all listeners.
// Keep a separate debt for each wire format so one cannot starve another.
type trialBudget struct {
	mu   sync.Mutex
	at   time.Time
	debt [trialKinds]time.Duration
}

func (b *trialBudget) advance(now time.Time) {
	elapsed := now.Sub(b.at)
	if elapsed <= 0 {
		return
	}
	b.at = now
	active := 0
	for _, d := range b.debt {
		if d > 0 {
			active++
		}
	}
	if active > 0 {
		share := elapsed / time.Duration(10*active)
		for i, d := range b.debt {
			b.debt[i] = max(0, d-share)
		}
	}
}

func (b *trialBudget) allow(kind trialKind, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.advance(now)
	return b.debt[kind] < trialBurst
}

func (b *trialBudget) charge(kind trialKind, start, now time.Time) {
	b.mu.Lock()
	b.advance(now)
	b.debt[kind] += now.Sub(start)
	b.mu.Unlock()
}
