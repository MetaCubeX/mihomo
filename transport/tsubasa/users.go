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

// A known address gets one direct attempt. All listeners share 100 ms
// per second for unsuccessful searches across the remaining credentials.
// A nil key with complete=false means the budget prevented a full search.
func (e *endpoint) tryKeys(addr net.Addr, start time.Time, try func(*credentials) bool) (found *credentials, complete bool) {
	from := addrPort(addr)
	known := e.known[from]
	if e.accepts(known) && try(known) {
		return known, true
	}
	users := e.users.Load()
	if start.IsZero() {
		if users == nil && known == e.keys {
			return nil, true
		}
		start = time.Now()
	}
	if !e.trials.allow(start) {
		return nil, false
	}
	if e.keys != nil && e.keys != known && try(e.keys) {
		found = e.keys
	} else if users != nil {
		for _, key := range users.byPeer {
			if key != known && try(key) {
				found = key
				break
			}
		}
	}
	if found == nil {
		e.trials.charge(start, time.Now())
		return nil, true
	}
	if found.refuse != "" {
		return found, true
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
	return found, true
}

type trialBudget struct {
	mu    sync.Mutex
	until time.Time
}

func (b *trialBudget) allow(now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.until.Sub(now) < time.Second
}

func (b *trialBudget) charge(start, now time.Time) {
	b.mu.Lock()
	if b.until.Before(now) {
		b.until = now
	}
	b.until = b.until.Add(10 * now.Sub(start))
	b.mu.Unlock()
}
