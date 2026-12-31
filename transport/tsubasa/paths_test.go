package tsubasa

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math/bits"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/exp/slices"
)

func waitPaths(t *testing.T, s *session, ready, active int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		s.mu.Lock()
		n := 0
		for _, p := range s.paths {
			if p != nil && !p.dead && p.tx.reported {
				n++
			}
		}
		mask, err := s.activePaths, s.closed
		s.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		if n == ready && (active == 0 || bits.OnesCount16(mask) == active) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("ready %d/%d, active %016b, want %d", n, ready, mask, active)
		}
		time.Sleep(time.Millisecond)
	}
}

// Exercise the socket lifecycle separately from the timing of random draws.
func tryPort(t *testing.T, s *session, port uint16) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		s.mu.Lock()
		if slices.Contains(s.plan.ports, port) && !s.plan.opening {
			target := netip.AddrPortFrom(s.plan.primary.Addr(), port)
			s.dialPath(byte(bits.TrailingZeros16(^s.openPaths())), target, pathTrial)
			s.mu.Unlock()
			return
		}
		s.mu.Unlock()
		if time.Now().After(deadline) {
			t.Fatal("missing port declaration")
		}
		time.Sleep(time.Millisecond)
	}
}

func exchange(t *testing.T, c *Conn, size int) {
	t.Helper()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	data := randomBytes(size)
	if c.udp && size > quicMinInitialSize {
		data[0] &^= quicFixedBit // Keep the payload distinct from a QUIC MTU probe.
	}
	if _, err := c.Write(data); err != nil {
		t.Fatal(err)
	}
	if c.udp {
		if got, err := c.ReadDatagram(); err != nil || !bytes.Equal(got, data) {
			t.Fatalf("UDP echo %d/%d: %v", len(got), size, err)
		}
		return
	}
	got := make([]byte, size)
	if n, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("echo %d/%d: %v", n, size, err)
	}
}

func TestMultipath(t *testing.T) {
	for name, cfg := range map[string]Config{
		"raw":        {},
		"obfs":       {Obfs: true},
		"tls-prefix": {Obfs: true, ObfsPrefix: "tls", FEC: true},
		"quic":       {Look: "quic", LookName: "example.org"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg.Paths = 3
			accepted := make(chan *session, 1)
			client := testPair(t, cfg, func(network, address string, c *Conn) {
				if network == "tcp" {
					accepted <- c.session
				}
				echoHandler(network, address, c)
			}, nil, 15301, 15302, 15303)
			c, err := client.DialContext(context.Background(), "tcp", "target.example:443")
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			exchange(t, c, 100)
			peer := <-accepted
			waitPaths(t, c.session, 3, 0)
			tryPort(t, c.session, 15301)
			waitPaths(t, c.session, 4, 0)
			waitPaths(t, peer, 4, 0)

			c.mu.Lock()
			var ports [4]uint16
			for id := range ports {
				ports[id] = addrPort(c.paths[id].remote).Port()
			}
			c.mu.Unlock()
			peer.mu.Lock()
			for id, port := range ports {
				if p := peer.paths[id]; p == nil || addrPort(p.conn.LocalAddr()).Port() != port {
					t.Errorf("path %d did not return from port %d", id, port)
				}
				if id < 3 && port != 15300 || id == 3 && port != 15301 {
					t.Errorf("path %d opened on port %d", id, port)
				}
			}
			peer.mu.Unlock()

			exchange(t, c, 512<<10)
			u, err := client.DialContext(context.Background(), "udp", "example.org:53")
			if err != nil {
				t.Fatal(err)
			}
			defer u.Close()
			u.SetDeadline(time.Now().Add(3 * time.Second))
			data := bytes.Repeat([]byte{0x12}, 4800)
			for i := 0; i < 6; i++ {
				if _, err = u.Write(data); err != nil {
					t.Fatal(err)
				}
				if got, err := u.ReadDatagram(); err != nil || !bytes.Equal(got, data) {
					t.Fatalf("UDP datagram %d: %v", i, err)
				}
			}
		})
	}
}

func TestPathLimit(t *testing.T) {
	for _, ports := range [][]uint16{{0}, {443, 443}, {1, 2, 3, 4, 5, 6, 7, 8, 9}} {
		cfg := Config{Ports: ports, Password: testPassword}
		if cfg.Validate() == nil {
			t.Fatal("accepted ports", ports)
		}
	}
	for _, n := range []int{-1, maxPaths + 1} {
		cfg := Config{Paths: n, Password: testPassword}
		if cfg.Validate() == nil {
			t.Fatal("accepted paths", n)
		}
	}
	client := testPair(t, Config{Paths: maxPaths}, echoHandler, nil)
	c, err := client.DialContext(context.Background(), "tcp", "example.org:443")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	waitPaths(t, c.session, maxPaths, 0)
	exchange(t, c, 256<<10)
}

type silentPath struct {
	net.PacketConn
	silent atomic.Bool
}

func (p *silentPath) WriteTo(b []byte, addr net.Addr) (int, error) {
	if p.silent.Load() {
		return len(b), nil
	}
	return p.PacketConn.WriteTo(b, addr)
}

func TestHandshakeAlternates(t *testing.T) {
	t.Run("look-name", func(t *testing.T) {
		client := testPair(t, Config{Look: "quic", LookName: "a.example.org, b.example.org"}, echoHandler, nil)
		conn := dialedSocket{newMemoryPacketConn(1), newMemoryPacketConn(443)}
		defer conn.Close()
		site := client.siteFor(addrPort(conn.remote), 0, true)
		first := client.chooseFlow(conn, site, false, "", "")
		client.lookCache.recordFlow(first, 20, false, time.Now())
		second := client.chooseFlow(conn, site, false, "", "")
		if first.name != "a.example.org" || second.name != "b.example.org" || second.credit != 0 {
			t.Fatal("did not try the next configured name", first, second)
		}
		client.lookCache.recordFlow(second, 22, false, time.Now())
		main := client.chooseFlow(conn, site, false, "", "")
		probe := client.chooseFlow(conn, site, true, "", "")
		if main.credit != 20 || probe.credit != trialCredit || probe.name == main.name {
			t.Fatal("did not separate data and trial flows", main, probe)
		}
		client.lookCache.recordFlow(probe, probe.trial, true, time.Now())
		if next := client.chooseFlow(conn, site, false, "", ""); next.name != probe.name || next.credit != 0 {
			t.Fatal("ignored a name that outlasted the cutoff", next)
		}
		conn.remote = newMemoryPacketConn(8443)
		if next := client.chooseFlow(conn, site, false, "", ""); next.name != first.name {
			t.Fatal("applied the first port's name history to a second port", next)
		}
	})
	for name, look := range map[string]string{"raw": "", "quic": "quic"} {
		t.Run(name+"/ports", func(t *testing.T) {
			cfg := Config{Look: look, Ports: []uint16{15301, 15302}}
			if look != "" {
				cfg.LookName = "a.example.org, b.example.org"
			}
			client := testPair(t, cfg, echoHandler, nil, 15301, 15302, 15303)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			c, err := client.DialContext(ctx, "tcp", "example.org:443")
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			exchange(t, c, 1024)
			waitPaths(t, c.session, 2, 1)
			c.mu.Lock()
			first, second := addrPort(c.paths[0].remote), addrPort(c.paths[1].remote)
			ports := slices.Clone(c.plan.ports)
			c.mu.Unlock()
			if !slices.Equal(ports, cfg.Ports) || first == second || !slices.Contains(ports, first.Port()) || !slices.Contains(ports, second.Port()) {
				t.Fatal(first, second, ports)
			}
			if look == "quic" {
				forward := netip.MustParseAddrPort("192.0.2.10:15301")
				c.mu.Lock()
				r := c.plan.newFlowRenewal(forward)
				c.mu.Unlock()
				r.cancel()
				if len(r.targets) != 3 || r.targets[0] != forward || !slices.Contains(r.targets, first) || !slices.Contains(r.targets, second) {
					t.Fatal("wrong forwarding destinations", r.targets)
				}
			}
			cfg.Password, cfg.Ports = testPassword, []uint16{15303}
			if err := client.UpdateConfig(ctx, cfg); err != nil {
				t.Fatal(err)
			}
			exchange(t, c, 1024)
			c.mu.Lock()
			at := addrPort(c.paths[0].remote)
			c.mu.Unlock()
			if at.Port() != 15303 {
				t.Fatal("retained a port outside the configured set", at)
			}

			// The resolver still returns the original port. A blocked
			// dial to the first new port must not hold up the second.
			cfg.Ports = []uint16{15304, 15302}
			dial := client.config.DialPath
			cfg.DialPath = func(ctx context.Context, target netip.AddrPort) (net.PacketConn, net.Addr, error) {
				if target.Port() == 15304 {
					<-ctx.Done()
					return nil, nil, ctx.Err()
				}
				return dial(ctx, target)
			}
			if err := client.UpdateConfig(ctx, cfg); err != nil {
				t.Fatal(err)
			}
			exchange(t, c, 1024)
		})
		t.Run(name, func(t *testing.T) {
			cfg := Config{Look: look, Also: []netip.AddrPort{
				netip.MustParseAddrPort("192.0.2.1:15301"),
				netip.MustParseAddrPort("192.0.2.1:15302"),
			}}
			client := testPair(t, cfg, echoHandler, func(c net.PacketConn, addr net.Addr) net.PacketConn {
				p := &silentPath{PacketConn: c}
				p.silent.Store(addrPort(addr).Port() != 15302)
				return p
			}, 15301, 15302)
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			c, err := client.DialContext(ctx, "tcp", "example.org:443")
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			exchange(t, c, 1024)

			// Reconfigure without the alternate list. Only the address
			// that answered the original handshake is reachable.
			if err := client.UpdateConfig(ctx, Config{Password: testPassword, Look: look}); err != nil {
				t.Fatal(err)
			}
			exchange(t, c, 1024)
		})
	}
}

func TestFallbackServer(t *testing.T) {
	server := testPair(t, Config{}, echoHandler, nil)
	stopped := make(chan struct{})
	blocked := func(ctx context.Context) (net.PacketConn, net.Addr, error) {
		<-ctx.Done()
		close(stopped)
		return nil, nil, ctx.Err()
	}
	client, err := NewClient(Config{Password: testPassword}, []ServerDialer{{Dial: blocked}, server.dialer})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	client.keys = testCredentials()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	c, err := client.DialContext(ctx, "udp", "example.org:53")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	exchange(t, c, 512)
	select {
	case <-stopped:
	case <-ctx.Done():
		t.Fatal("primary dial survived a successful fallback")
	}
}

func TestAlternateDuringDial(t *testing.T) {
	server := testPair(t, Config{}, echoHandler, nil)
	cfg := Config{
		Password: testPassword, DialPath: server.config.DialPath,
		Also: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:0")},
	}
	blocked := func(ctx context.Context) (net.PacketConn, net.Addr, error) {
		<-ctx.Done()
		return nil, nil, ctx.Err()
	}
	client, err := NewClient(cfg, []ServerDialer{{Dial: blocked, Port: server.dialer.Port}})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	client.keys = testCredentials()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	c, err := client.DialContext(ctx, "tcp", "example.org:443")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	exchange(t, c, 512)
}

func TestSwitchTo(t *testing.T) {
	server := testPair(t, Config{}, echoHandler, nil)
	unavailable := ServerDialer{Dial: func(context.Context) (net.PacketConn, net.Addr, error) { return nil, nil, net.ErrClosed }}
	client, err := NewClient(Config{Password: testPassword}, []ServerDialer{unavailable, server.dialer, unavailable})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	client.keys = testCredentials()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := client.SwitchTo(ctx, 2); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("unreachable server: %v", err)
	}
	if err := client.SwitchTo(ctx, 1); err != nil {
		t.Fatal(err)
	}
	c, err := client.DialContext(ctx, "tcp", "example.org:443")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	exchange(t, c, 512)
	if err := client.SwitchTo(ctx, 0); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("unreachable primary: %v", err)
	}
	exchange(t, c, 512)
}

func TestReconfigureDuringHandshake(t *testing.T) {
	server := testPair(t, Config{}, echoHandler, nil)
	started := make(chan struct{})
	var calls atomic.Int32
	dial := func(ctx context.Context) (net.PacketConn, net.Addr, error) {
		if calls.Add(1) == 1 {
			close(started)
			<-ctx.Done()
			return nil, nil, ctx.Err()
		}
		return server.dialer.Dial(ctx)
	}
	client, err := NewClient(Config{Password: testPassword}, []ServerDialer{{Dial: dial, Port: server.dialer.Port}})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	client.keys = testCredentials()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	connected := make(chan *Conn, 1)
	go func() {
		c, _ := client.DialContext(ctx, "tcp", "example.org:443")
		connected <- c
	}()
	<-started
	if err := client.UpdateConfig(ctx, Config{Password: testPassword, Ports: []uint16{0}}); err == nil || len(client.starting) == 0 {
		t.Fatal("invalid ports interrupted the handshake")
	}
	if err := client.UpdateConfig(ctx, Config{Password: testPassword, Look: "quic"}); err != nil {
		t.Fatal(err)
	}
	c := <-connected
	if c == nil {
		t.Fatal("first caller did not resume the handshake")
	}
	defer c.Close()
	exchange(t, c, 1024)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.wire.mode != quic {
		t.Fatal("startup used the superseded configuration")
	}
}

func TestPathFailover(t *testing.T) {
	for _, failure := range []string{"closed", "silent"} {
		t.Run(failure, func(t *testing.T) {
			client := testPair(t, Config{}, echoHandler, func(c net.PacketConn, _ net.Addr) net.PacketConn {
				return &silentPath{PacketConn: c}
			}, 15301)
			c, err := client.DialContext(context.Background(), "tcp", "example.org:443")
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			tryPort(t, c.session, 15301)
			waitPaths(t, c.session, 2, 1)
			c.mu.Lock()
			p := c.paths[bits.TrailingZeros16(c.activePaths)]
			c.mu.Unlock()
			if failure == "closed" {
				p.conn.Close()
			} else {
				p.conn.(*silentPath).silent.Store(true)
			}
			exchange(t, c, 64<<10)
			c.mu.Lock()
			if failure == "closed" && c.paths[p.id] == p {
				t.Error("closed path still attached")
			}
			c.mu.Unlock()
		})
	}
}

func TestPortWithdrawal(t *testing.T) {
	for _, limit := range []int{1, 2} {
		client := testPair(t, Config{Paths: limit}, echoHandler, nil, 15301)
		c, err := client.DialContext(context.Background(), "tcp", "example.org:443")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		u, err := client.DialContext(context.Background(), "udp", "example.org:53")
		if err != nil {
			t.Fatal(err)
		}
		defer u.Close()
		waitPaths(t, c.session, limit, 0)
		tryPort(t, c.session, 15301)
		waitPaths(t, c.session, limit+1, 0)
		exchange(t, c, 100)
		exchange(t, u, 100)
		c.mu.Lock()
		primary := c.paths[0].remote.(*memoryPacketConn)
		c.mu.Unlock()
		primary.Close()
		deadline := time.Now().Add(3 * time.Second)
		for {
			c.mu.Lock()
			updated := len(c.plan.ports) == 1 && c.plan.ports[0] == 15301
			for _, p := range c.paths {
				if p != nil && p.remote == primary {
					updated = false
				}
			}
			c.mu.Unlock()
			if updated {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("withdrawn port still in use")
			}
			time.Sleep(time.Millisecond)
		}
		waitPaths(t, c.session, limit, 0)
		exchange(t, c, 64<<10)
		exchange(t, u, 4800)
	}
}

func TestUnavailablePort(t *testing.T) {
	client := testPair(t, Config{Paths: 2}, echoHandler, nil, 15301, 15302)
	dial := client.config.DialPath
	var failures atomic.Int32
	client.config.DialPath = func(ctx context.Context, target netip.AddrPort) (net.PacketConn, net.Addr, error) {
		if target.Port() == 15301 {
			failures.Add(1)
			return nil, nil, net.ErrClosed
		}
		return dial(ctx, target)
	}
	c, err := client.DialContext(context.Background(), "tcp", "example.org:443")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	waitPaths(t, c.session, 2, 0)
	tryPort(t, c.session, 15301)
	deadline := time.Now().Add(time.Second)
	for failures.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if failures.Load() != 1 {
		t.Fatal("attempts on unavailable port", failures.Load())
	}
	exchange(t, c, 64<<10)
}

func TestCloseWhileOpeningPath(t *testing.T) {
	started := make(chan struct{}, 1)
	client := testPair(t, Config{Paths: 2, DialPath: func(ctx context.Context, _ netip.AddrPort) (net.PacketConn, net.Addr, error) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-ctx.Done()
		return nil, nil, ctx.Err()
	}}, echoHandler, nil)
	c, err := client.DialContext(context.Background(), "tcp", "example.org:443")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("extra path not opened")
	}
	exchange(t, c, 1024)
	client.Close()
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
}

func TestCloseWhileJoiningQUIC(t *testing.T) {
	a, b := newMemoryPacketConn(1), newMemoryPacketConn(2)
	b.packets = make(chan message)
	defer b.Close()
	client := testPair(t, Config{Paths: 2, Look: "quic", DialPath: func(context.Context, netip.AddrPort) (net.PacketConn, net.Addr, error) {
		return a, b, nil
	}}, echoHandler, nil)
	c, err := client.DialContext(context.Background(), "tcp", "example.org:443")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	b.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := b.ReadFrom(make([]byte, 2048)); err != nil {
		t.Fatal(err)
	}
	// The second Initial is blocked on the unbuffered channel. The original path works.
	exchange(t, c, 1024)
	done := make(chan struct{})
	go func() {
		client.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("pending QUIC path handshake survived client close")
	}
}

type blockedWriter struct {
	net.PacketConn
	started chan struct{}
}

func (p blockedWriter) WriteTo(b []byte, addr net.Addr) (int, error) {
	select {
	case p.started <- struct{}{}:
	default:
	}
	return p.PacketConn.WriteTo(b, addr)
}

func TestBlockedPathWrite(t *testing.T) {
	client := testPair(t, Config{Paths: 1}, echoHandler, nil, 15301)
	a, b := newMemoryPacketConn(1), newMemoryPacketConn(2)
	b.packets = make(chan message)
	defer b.Close()
	started := make(chan struct{}, 1)
	dial := client.config.DialPath
	client.config.DialPath = func(ctx context.Context, addr netip.AddrPort) (net.PacketConn, net.Addr, error) {
		if addr.Port() == 15301 {
			return &blockedWriter{a, started}, b, nil
		}
		return dial(ctx, addr)
	}
	c, err := client.DialContext(context.Background(), "tcp", "example.org:443")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	tryPort(t, c.session, 15301)
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("additional path did not send a probe")
	}
	// Nothing reads from b. The original path must work while the
	// additional path is still blocked on its first probe.
	c.SetDeadline(time.Now().Add(time.Second))
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	var reply [4]byte
	if _, err := io.ReadFull(c, reply[:]); err != nil || string(reply[:]) != "ping" {
		t.Fatal("echo on the original path", string(reply[:]), err)
	}
}

func TestIdleExploration(t *testing.T) {
	target := make(chan netip.AddrPort, 1)
	s := newSession(&wire{}, Config{Paths: 1, DialPath: func(_ context.Context, addr netip.AddrPort) (net.PacketConn, net.Addr, error) {
		target <- addr
		return nil, nil, net.ErrClosed
	}}, nil, nil)
	s.limit = 1
	s.keepEvery = keepAlive // keep the randomized keepalive outside the observation window
	s.plan = &pathPlan{
		ctx: context.Background(), primary: netip.MustParseAddrPort("192.0.2.1:15300"),
		ports: []uint16{15300, 15301, 15302},
	}
	start := time.Now()
	for i := 0; i < 2; i++ {
		s.paths[i] = newPath(byte(i), newMemoryPacketConn(15300+i), DefaultMTU, start)
		s.paths[i].tx.reported = true
	}
	now := start.Add(11 * time.Second)
	s.maintainPaths(now, now.Add(time.Second))
	s.workers.Wait()
	if len(target) != 0 || len(s.out) != 0 {
		t.Fatal("idle session sent unnecessary probes or opened another socket")
	}
	// Path 0 carries our traffic, path 1 carries the peer's traffic.
	s.lastTraffic, s.paths[1].lastData = now, now
	s.plan.mark(netip.MustParseAddrPort("192.0.2.1:15302"), true)
	s.maintainPaths(now, now.Add(time.Second))
	s.workers.Wait()
	select {
	case addr := <-target:
		if addr.Port() == 15302 || !slices.Contains(s.plan.ports, addr.Port()) {
			t.Fatal("tried an unavailable port", addr)
		}
	default:
		t.Fatal("no trial with asymmetric paths")
	}
}

func TestPrefixTrial(t *testing.T) {
	cfg := Config{Obfs: true, Autotune: time.Minute, MTU: DefaultMTU}
	s := newSession(&wire{client: true, mode: obfuscated, caps: capabilities}, cfg, nil, nil)
	s.installPath(newPath(1, nil, s.config.MTU, s.epoch), s.epoch)
	size := s.payloadLimit()
	step := func(elapsed time.Duration, sent, lost uint64) {
		p := s.paths[1]
		p.tx.counted += sent
		p.tx.missing += lost
		s.autotune(s.epoch.Add(elapsed*time.Second), s.epoch.Add(time.Hour))
	}
	step(4, 100, 100)
	// A queued reply that only fits without a prefix cannot be sent
	// after the trial switches to the longer header.
	s.probes(s.paths[0], []byte{0, 0, 0, 1, 1, 0, 32, 1})
	step(16, 1000, 150)
	if s.wire.mode != tlsPrefix || s.payloadLimit() != size-tlsPrefixSize {
		t.Fatal("alternate prefix did not update the payload limit")
	}
	s.sendProbes()
	if len(s.cal.answer.sizes) != 0 || s.paths[0].writes.pending != 0 {
		t.Fatal("unusable probe left in the queue")
	}
	queued := make([]byte, size)
	queued[0] = frameRepair
	if len(queued)+s.outgoingWire(queued).overhead() != cfg.MTU || s.outgoingWire(queued[:size-tlsPrefixSize]).mode != tlsPrefix {
		t.Fatal("prefix change exceeded the MTU or affected a new packet")
	}
	queued[0] = frameProbe
	be.PutUint16(queued[probeSizeOffset:], uint16(cfg.MTU-100))
	if s.outgoingWire(queued[:size-100]).mode != obfuscated {
		t.Fatal("prefix change altered an outstanding probe")
	}
	step(20, 1000, 1000)
	step(32, 1000, 10)
	if s.wire.mode != tlsPrefix || s.tune.best.lost != 10 {
		t.Fatal("included the settling period or ignored path 1")
	}
	step(62, 1000, 250)
	if s.wire.mode != obfuscated || !s.tune.until.IsZero() {
		t.Fatal("did not retest after a significant increase in loss")
	}
	step(66, 0, 0)
	step(78, 10, 1)
	step(82, 0, 0)
	step(94, 10, 0)
	if s.wire.mode != obfuscated {
		t.Fatal("switched prefixes without enough evidence")
	}
}

func TestPathQuality(t *testing.T) {
	s := newSession(&wire{keys: &keyPair{}}, Config{MTU: DefaultMTU}, nil, nil)
	s.limit = 1
	now := s.epoch
	s.installPath(newPath(1, nil, s.config.MTU, now), now)
	report := func(id byte, n, packets uint64, out, back time.Duration) {
		p := s.paths[id]
		p.tx.sent(n, 1000, now.Sub(s.epoch), now, false, false)
		at := now.Add(out + time.Hour)
		rx := pathStats{epoch: s.epoch}
		rx.counter, rx.packets, rx.bytes, rx.highestAt = uint64(id)<<packetNumberBits|n, packets, packets*1000, at
		s.fields(rx.appendReport(nil, id, at, DefaultMTU, s.wire.caps), now.Add(out+back))
	}
	s.lastTraffic = now
	report(0, 100, 101, 10*time.Millisecond, 50*time.Millisecond)
	report(1, 100, 101, 25*time.Millisecond, 2*time.Millisecond)
	if s.pickPath().id != 0 {
		t.Fatal("reverse delay determined the outbound path")
	}
	now = now.Add(300 * time.Millisecond)
	report(0, 700, 465, 10*time.Millisecond, 50*time.Millisecond)
	report(1, 700, 701, 25*time.Millisecond, 2*time.Millisecond)
	if s.pickPath().id != 0 {
		t.Fatal("trial displaced an incumbent before 800 samples")
	}
	now = now.Add(300 * time.Millisecond)
	report(1, 900, 901, 25*time.Millisecond, 2*time.Millisecond)
	if s.pickPath().id != 1 {
		t.Fatal("continued sending on a lossy path")
	}
	now = now.Add(300 * time.Millisecond)
	report(0, 2000, 1765, 10*time.Millisecond, 50*time.Millisecond)
	report(1, 2000, 2001, 25*time.Millisecond, 2*time.Millisecond)
	s.evaluate(now.Add(350 * time.Millisecond))
	now = now.Add(650 * time.Millisecond)
	report(1, 4000, 2201, 25*time.Millisecond, 2*time.Millisecond)
	if s.pickPath().id != 0 {
		t.Fatal("recovered path was not reconsidered")
	}
}

func TestStreamPathReports(t *testing.T) {
	var rx receiver
	now := time.Now()
	arrive := func(id byte, n uint64) {
		rx.accept(streamPacket{path: id, base: 1, number: n}, now)
	}
	arrive(0, 1)
	arrive(1, 3)
	for n := uint64(4); n <= 7; n++ {
		arrive(0, n)
	}
	// Both paths have passed packet 2. Path 0 has also passed 4 to 7.
	p, ok := parseStreamPacket(rx.report(now, capabilities, 1400))
	if !ok || p.ack == nil || p.ack.paths == nil || p.ack.settled != 4 || p.ack.paths[0] != 8 {
		t.Fatal("missing per-path progress", p.ack)
	}
	var progress ackProgress
	if !progress.update(p.ack) || progress.passed(0) != 8 {
		t.Fatal("fast path loss was not detected")
	}
	if progress.passed(1) != 4 {
		t.Fatal("reported a loss while another path could still deliver")
	}
	for n := uint64(8); n <= 11; n++ {
		arrive(1, n)
	}
	p, ok = parseStreamPacket(rx.report(now, capabilities, 1400))
	if !ok || p.ack == nil || !progress.update(p.ack) || progress.passed(1) != 12 {
		t.Fatal("missing progress on second path")
	}
	for _, invalid := range [][]byte{{maxPaths, 0}, {1, 9}} {
		b := append([]byte{streamTally, 7, 6, 6, 0, streamPaths, 1}, invalid...)
		if _, ok := parseStreamPacket(appendReport(nil, b)); ok {
			t.Fatal("accepted invalid path progress", invalid)
		}
	}
}

func TestLateStreamPacket(t *testing.T) {
	keys := testCredentials()
	rx := &wire{credentials: keys, caps: capabilities, client: true, keys: trafficKeys(keys.psk, nil, true, true)}
	tx := &wire{credentials: keys, caps: capabilities, keys: trafficKeys(keys.psk, nil, true, false)}
	s := newSession(rx, Config{MTU: DefaultMTU}, nil, nil)
	m := s.newMux(0x80000001)
	m.peerKnows = true
	b := []byte{1, 1, 0, streamPing}
	packet, err := tx.seal(append([]byte{frameShortStream}, b...))
	if err != nil {
		t.Fatal(err)
	}
	// Hold the session lock through the move. The reader must still be
	// able to queue the first packet and read the duplicate.
	a, peer := newMemoryPacketConn(1), newMemoryPacketConn(2)
	a.packets = make(chan message)
	defer peer.Close()
	s.mu.Lock()
	defer func() {
		s.shutdown(net.ErrClosed)
		s.mu.Unlock()
		a.Close()
		s.workers.Wait()
	}()
	s.inbox.bind(s)
	s.paths[0].conn = a
	s.workers.Add(1)
	go s.readPath(s.paths[0], rx)
	if err := peer.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := peer.WriteTo(packet, a); err != nil {
			t.Fatal(err)
		}
	}
	s.startDrain(s.epoch)
	s.wire = &wire{caps: capabilities, client: true}
	s.inbox.bind(s)
	s.resumeStreams(s.epoch)
	s.processPackets()
	if len(m.input) != 1 || m.streamHeader() != streamHeaderSize {
		t.Fatal("late packet confirmed the token on a new link")
	}
	s.receiveStream(0, frameShortStream, b, s.epoch, nil)
	if m.streamHeader() != shortStreamHeaderSize {
		t.Fatal("current link did not confirm the token")
	}
}

func TestPathRebinding(t *testing.T) {
	keys := testCredentials()
	tx := &wire{credentials: keys, id: 42, caps: capabilities, client: true, keys: trafficKeys(keys.psk, nil, true, true)}
	rx := &wire{credentials: keys, id: 42, caps: capabilities, keys: trafficKeys(keys.psk, nil, true, false)}
	s := newSession(rx, Config{MTU: DefaultMTU}, nil, nil)
	a, b := newMemoryPacketConn(1), newMemoryPacketConn(2)
	send := func() []byte {
		data, err := tx.sealOn(nil, 1, []byte{frameKeepalive})
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	first, late, moved := send(), send(), send()
	if !s.receive(first, a, a) {
		t.Fatal("failed to establish path")
	}
	s.server = &Server{}
	s.newMux(1)
	old, current := &endpoint{pc: a}, &endpoint{pc: b}
	if !current.receive(s, rx.id, moved, b) || !old.receive(s, rx.id, late, a) {
		t.Fatal("failed to deliver authenticated out-of-order packets")
	}
	bad := send()
	bad[len(bad)-1] ^= 1
	if old.receive(s, rx.id, bad, a) || old.receive(s, rx.id, moved, a) || len(s.inbox.waiting) != 2 {
		t.Fatal("damaged or replayed packet reached the session queue")
	}
	// The first of several completed handshakes returns while a reply
	// is waiting for the writer. The other handshakes have sent no data.
	s.rememberReturn(1, addrPort(b))
	for i := 1; i < maxStandby; i++ {
		s.rememberReturn(1, netip.AddrPortFrom(addrPort(b).Addr(), uint16(100+i)))
	}
	s.rememberReturn(1, netip.AddrPortFrom(addrPort(b).Addr(), 101))
	s.mu.Lock()
	s.paths[1].tx.measured = true
	s.queueFrame(s.paths[1], outboundFrame{data: []byte{frameKeepalive}})
	s.processPackets()
	s.mu.Unlock()
	select {
	case <-b.packets:
	case <-a.packets:
		t.Error("sent a queued reply to the previous address")
	case <-time.After(time.Second):
		t.Error("lost a queued reply on return")
	}
	s.mu.Lock()
	s.stopWriters()
	s.mu.Unlock()
	s.writers.Wait()
	if s.paths[1].conn != b || s.paths[1].remote != b || !s.paths[1].tx.measured {
		t.Fatal("late packet changed the return address")
	}
	if !old.receive(s, rx.id, send(), a) {
		t.Fatal("failed to queue packet before listener removal")
	}
	old.closed.Store(true)
	s.processPackets()
	if s.paths[1].conn != b {
		t.Fatal("queued packet reactivated a removed listener")
	}
}

func TestStreamReports(t *testing.T) {
	s := newSession(&wire{caps: capabilities, keys: &keyPair{}}, Config{MTU: DefaultMTU}, nil, nil)
	m := s.newMux(1)
	now := s.epoch
	s.installPath(newPath(1, nil, s.config.MTU, now), now)
	for _, p := range s.paths[:2] {
		p.rx.add(uint64(p.id)<<packetNumberBits|1, 512, now)
		p.lastData = now
	}
	m.rx.accept(streamPacket{number: 1, base: 1}, now)
	m.rx.immediate, m.rx.whole = true, 2
	next := now.Add(time.Second)
	for i := 0; i < 2; i++ {
		frame := m.startTurn(now).nextFrame(now, &next)
		if frame.reports != 3 || !frame.filler || m.tx.number != 0 {
			t.Fatal("stream ACK lost its path reports or advanced the data sequence", i)
		}
		b := s.attachFields(frame.data, frame.path, frame.reports, now)
		_, fields, ok := splitFrame(b)
		if !ok || len(fields) != 2*shortReportSize || fields[0] != fieldShortReport || fields[fieldHeaderSize] != frame.path.id {
			t.Fatal("missing reports or wrong path priority", fields)
		}
		now = m.rx.ackAt
	}

	p := s.paths[0]
	p.rx.probed = true
	room := s.payloadLimit() - fieldsLengthSize - shortReportSize
	b := s.attachFields(make([]byte, room), p, 1, s.epoch)
	if len(b) != s.payloadLimit() || !p.rx.probed {
		t.Fatal("discarded a bitmap that did not fit")
	}
	b = s.attachFields([]byte{frameNone}, p, 1, s.epoch)
	_, fields, ok := splitFrame(b)
	if !ok || len(fields) != shortReportSize+reportBitmapSize || p.rx.probed {
		t.Fatal("missing deferred bitmap")
	}

	// Reusing a path number must preserve the reference for both counters.
	p.tx.last = deliverySample{number: 1<<24 - 1, packets: 1<<24 - 1, bytes: 1<<32 - 512}
	s.removePath(p)
	now = s.epoch.Add(16 * time.Second)
	p = newPath(0, nil, DefaultMTU, now)
	s.installPath(p, now)
	p.tx.sent(1<<24, 1024, now.Sub(s.epoch), now, true, false)
	rx := pathStats{epoch: s.epoch}
	rx.packets, rx.bytes = 1<<24-1, 1<<32-512
	rx.add(1<<24, 1024, now.Add(7*time.Second))
	s.fields(rx.appendReport(nil, 0, rx.highestAt, DefaultMTU, s.wire.caps), now)
	if a := p.tx.last; !p.tx.reported || a.number != 1<<24 || a.packets != 1<<24 || a.bytes != 1<<32+512 || a.arrived != 23*time.Second {
		t.Fatal("short report lost high bits", a)
	}

	// A different path shares the peer clock but has independent totals.
	q := &s.paths[1].tx
	q.sent(0, 512, now.Sub(s.epoch), now, true, false)
	rx = pathStats{epoch: s.epoch}
	rx.add(1<<packetNumberBits, 512, now.Add(9*time.Second))
	s.fields(rx.appendReport(nil, 1, rx.highestAt.Add(time.Millisecond), DefaultMTU, s.wire.caps), now)
	if !q.reported || q.last.arrived != 25*time.Second || q.last.hold != time.Millisecond {
		t.Fatal("wrong peer clock", q.last)
	}
	offset := s.peerOffset
	s.fields(rx.appendReport(nil, 1, rx.highestAt.Add(time.Minute), DefaultMTU, s.wire.caps), now.Add(time.Minute))
	if q.last.hold != maxReportHold || s.peerOffset != offset {
		t.Fatal("saturated delay changed the clock")
	}

	// The first packet after a return asks about the previous flow.
	// Its bitmap may arrive behind a later, ordinary path report.
	other := s.paths[1]
	other.budget = flowBudget{first: 1}
	other.prior = &flowTest{sent: []uint64{0}}
	q.sent(1, 128, now.Sub(s.epoch), now, false, true)
	rx.add(1<<packetNumberBits|1, 128, now)
	rx.probed = true
	delayed := rx.appendReport(nil, 1, now, DefaultMTU, s.wire.caps)
	q.sent(2, 512, now.Sub(s.epoch), now, true, false)
	rx.add(1<<packetNumberBits|2, 512, now)
	s.fields(rx.appendReport(nil, 1, now, DefaultMTU, s.wire.caps), now)
	if other.prior == nil || !other.budget.settled {
		t.Fatal("ordinary report discarded the pending probe")
	}
	s.fields(delayed, now)
	if other.prior != nil || q.last.number != 2 {
		t.Fatal("lost a delayed bitmap or rolled back the delivery sample")
	}

	s.wire.caps &^= capShortReport
	last := q.last
	s.fields(rx.appendReport(nil, 1, rx.highestAt, DefaultMTU, capShortReport), now)
	if q.last != last {
		t.Fatal("accepted an unnegotiated short report")
	}
	b = s.attachFields([]byte{frameNone}, p, 1, now)
	_, fields, ok = splitFrame(b)
	if !ok || len(fields) != pathReportSize || fields[0] != fieldReport {
		t.Fatal("missing legacy report")
	}
}

func TestPortDeclarations(t *testing.T) {
	now := time.Now()
	cfg := Config{MTU: DefaultMTU}
	server := newSession(&wire{}, cfg, nil, nil)
	client := newSession(&wire{}, cfg, nil, nil)
	client.plan = &pathPlan{primary: netip.MustParseAddrPort("192.0.2.1:15300")}
	server.declare(fieldPorts, []byte{0, 1, 0, 2, 0, 2, 0, 0, 0, 3})
	_, first, ok := splitFrame(server.attachFields([]byte{frameKeepalive}, server.paths[0], 0, now))
	if !ok {
		t.Fatal("missing port declaration")
	}
	client.fields(first, now)
	_, ack, _ := splitFrame(client.attachFields([]byte{frameNone}, client.paths[0], 0, now))
	if len(client.plan.ports) != 2 || len(client.plan.spare) != 1 || client.plan.spare[0] != 3 {
		t.Fatal(client.plan.ports, client.plan.spare)
	}
	// Lose the first acknowledgement, then deliver it after the list changes.
	server.retryDeclarations(now.Add(time.Second), now.Add(2*time.Second))
	select {
	case f := <-server.out:
		if _, retry, ok := splitFrame(server.attachFields(f.data, server.paths[0], 0, now.Add(time.Second))); !ok || !bytes.Equal(first, retry) {
			t.Fatal("lost declaration was not repeated")
		}
	default:
		t.Fatal("no retry without traffic")
	}
	server.declare(fieldPorts, []byte{0, 4, 0, 5})
	server.fields(ack, now)
	_, second, ok := splitFrame(server.attachFields([]byte{frameKeepalive}, server.paths[0], 0, now))
	if !ok || len(second) == 0 {
		t.Fatal("old acknowledgement hid new declaration")
	}
	client.fields(second, now)
	_, current, _ := splitFrame(client.attachFields([]byte{frameNone}, client.paths[0], 0, now))
	server.fields(current, now.Add(30*time.Millisecond))
	client.fields(first, now)
	_, previous, _ := splitFrame(client.attachFields([]byte{frameNone}, client.paths[0], 0, now))
	if server.declarationDelay() != 60*time.Millisecond || !bytes.Equal(previous, current) {
		t.Fatal("incorrect declaration timing or stale acknowledgement")
	}
	if !server.declarations[fieldPorts].retry.IsZero() || len(client.plan.ports) != 2 || client.plan.ports[0] != 4 {
		t.Fatal("port version rolled back")
	}

	// Credit travels in the other direction and covers all paths at once.
	client.wire.client = true
	client.wire.caps = capCredit
	client.setCredit(0, 20)
	client.setCredit(1, trialCredit)
	_, credit, _ := splitFrame(client.attachFields([]byte{frameKeepalive}, client.paths[0], 0, now))
	server.fields(credit, now)
	if server.credits[0] != 0 {
		t.Fatal("accepted credit without negotiation")
	}
	server.wire.caps = capCredit
	server.fields(credit, now)
	_, seen, _ := splitFrame(server.attachFields([]byte{frameNone}, server.paths[0], 0, now))
	client.fields(seen, now)
	server.installPath(newPath(1, nil, cfg.MTU, now), now)
	if !client.declarations[fieldCredit].retry.IsZero() || server.credits != client.credits || !server.paths[1].spent() {
		t.Fatal("credit was not acknowledged or applied to a new path")
	}
	p := server.paths[0]
	p.tx.next = 7
	if p.spent() {
		t.Fatal("blocked the final packet in the flow's share")
	}
	p.writes.pending++
	if !p.spent() {
		t.Fatal("did not reserve credit for queued packets")
	}
	p.budget.credit = minFlowPackets - 1
	p.tx.next, p.writes.pending = 1, 0
	if p.spent() {
		t.Fatal("greeting left no room for data")
	}
	p.budget.active = true
	if !p.spent() {
		t.Fatal("exceeded a single-packet share")
	}
	client.setCredit(0, 0)
	_, reset, _ := splitFrame(client.attachFields([]byte{frameKeepalive}, client.paths[0], 0, now))
	server.fields(reset, now)
	server.fields(credit, now)
	if p.spent() || !server.paths[1].spent() {
		t.Fatal("old credit overrode a newer declaration")
	}
}

func TestReconnectOnAdvertisedPort(t *testing.T) {
	var blocked atomic.Bool
	client := testPair(t, Config{}, echoHandler, func(c net.PacketConn, addr net.Addr) net.PacketConn {
		p := &silentPath{PacketConn: c}
		p.silent.Store(blocked.Load() && addrPort(addr).Port() == 15300)
		return p
	}, 15301)
	c, err := client.DialContext(context.Background(), "tcp", "example.org:443")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	tryPort(t, c.session, 15301)
	waitPaths(t, c.session, 2, 1)
	c.session.end()
	<-c.stopped
	other := netip.MustParseAddrPort("192.0.2.2:15300")
	if client.alternate(other, other).IsValid() {
		t.Fatal("ports reused after a change of server IP")
	}
	blocked.Store(true)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	next, err := client.DialContext(ctx, "tcp", "example.org:443")
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	if addrPort(next.RemoteAddr()).Port() != 15301 {
		t.Fatal("did not reconnect on the learned port")
	}
	exchange(t, next, 1024)
}

func TestCalibration(t *testing.T) {
	cfg := Calibration{
		Sizes: []int{1400, 450, 0, 200, 450, 900}, MinWire: 80, MaxWire: 1400, Repeat: 5,
	}
	search := sizeSearch{settings: cfg.forMTU(1300)}
	search.ask = func(sizes []int, count int) map[int]int {
		if count < cfg.Repeat {
			t.Fatalf("only %d probes requested", count)
		}
		replies := make(map[int]int)
		for i, size := range sizes {
			if size < 80 || size > 1300 || len(sizes) > 2 && i > 0 && sizes[i-1] >= size {
				t.Fatalf("invalid probe lengths %v", sizes)
			}
			if size < 380 || size > 650 && size <= 1200 {
				replies[size] = count
			}
		}
		return replies
	}
	low, high, mtu, ok := search.run(context.Background(), true)
	if !ok || low != 380 || high != 650 || mtu != 1200 || cfg.Sizes[0] != 1400 {
		t.Fatalf("window %d-%d, MTU %d, ok %v, sizes %v", low, high, mtu, ok, cfg.Sizes)
	}
}

func TestCalibrationReplies(t *testing.T) {
	client := testPair(t, Config{DisableCalibration: true}, echoHandler, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	m, err := client.lockMux(ctx)
	if err != nil {
		t.Fatal(err)
	}
	m.cal.generation = 1
	m.cal.replies = make(map[int]int)
	b := be.AppendUint32([]byte{frameProbeRequest}, m.cal.generation)
	b = append(b, 3)
	for _, size := range []uint16{128, 512, 1400} {
		b = append(be.AppendUint16(b, size), 200)
	}
	m.emit(b)
	m.mu.Unlock()
	for {
		m.mu.Lock()
		replies := m.cal.replies
		complete := replies[128] == 200 && replies[512] == 200 && replies[1400] == 200
		m.mu.Unlock()
		if complete {
			return
		}
		if ctx.Err() != nil {
			t.Fatal("incomplete survey")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestPathMTU(t *testing.T) {
	s := newSession(&wire{caps: capShort | capProbed, mode: tlsPrefix}, Config{MTU: DefaultMTU}, nil, nil)
	p := s.paths[0]
	now := s.epoch
	var batch sizeBatch
	for i := 0; i < 16; i++ {
		batch.add(120, false)
		batch.add(1440, false)
	}
	p.tx.checkSizes(&batch, 32, 16, 0, 16*120)
	if p.tx.suspect == 0 || p.tx.drops != 0 {
		t.Fatal("one batch should trigger a probe, not a firm limit")
	}
	s.checkMTU(p, 0, nil, now)
	if s.wireSize() != DefaultMTU/2+48 {
		t.Fatal("no room for half-packet repair")
	}
	var number uint64
	round := func(limit int) {
		t.Helper()
		s.maintainMTU(now, now.Add(time.Second))
		if len(s.out) != mtuSteps+2 {
			t.Fatal("missing probe batch")
		}
		rx := pathStats{epoch: now}
		for len(s.out) > 0 {
			f := <-s.out
			size := len(f.data) + s.wire.overhead()
			number++
			p.mtu.sent(number, size)
			if size <= limit {
				rx.add(number, size-s.wire.prefixSize(), now)
				rx.probed = true
			}
		}
		report := rx.appendReport(nil, 0, now, DefaultMTU, 0)
		if len(report) != pathReportSize+reportBitmapSize {
			t.Fatal("missing receipt bitmap")
		}
		s.checkMTU(p, number, report[pathReportSize:], now)
	}
	const limit = 1255
	for i := 0; i < 10 && !p.mtu.due.After(now); i++ {
		round(limit)
	}
	if n := s.wireSize(); n > limit || n < limit-8 || p.tx.rate.mss != n || p.mtu.rest != 30*time.Second {
		t.Fatal("path MTU did not converge", n, p.mtu.rest)
	}
	now = p.mtu.due
	round(DefaultMTU)
	if s.wireSize() != DefaultMTU || p.tx.limit != 0 {
		t.Fatal("failed to lift size restriction")
	}
	// A report that no longer covers the first probe warrants one
	// repeat, not a permanent reduction to the smallest size.
	p.mtu = pathMTU{limit: limit, low: limit, high: DefaultMTU, final: true, confirmed: limit}
	for i := range p.mtu.probes {
		p.mtu.sent(uint64(i+1), limit)
	}
	s.checkMTU(p, reportBitmapBits+1, nil, now)
	if !p.mtu.repeated || p.mtu.waiting || p.mtu.due != now {
		t.Fatal("lost probe report did not trigger a retry")
	}
	p.tx.all = delivery{sent: 100, received: 75}
	round(limit)
	if p.mtu.rest != mtuRetry || p.mtu.due != now.Add(mtuRetry) {
		t.Fatal("congested path retained a long MTU timeout")
	}
	now = p.mtu.due
	round(DefaultMTU)
	if s.wireSize() != DefaultMTU || p.mtu.guesses != 0 {
		t.Fatal("MTU did not recover after transient loss")
	}
	p.tx.all = delivery{}

	s.wire.caps = capShort
	p.tx.drops = 1376
	s.checkMTU(p, number, nil, now)
	if s.wireSize() != mtuFallback || !p.mtu.due.IsZero() {
		t.Fatal("expected conservative size without probe support")
	}

	// QUIC limits outgoing packets without changing the MTU advertised
	// to the other end. Each new server flow has its own warmup.
	client := newSession(&wire{mode: quic, client: true}, s.config, nil, nil)
	if client.wireSize() != initialSize || client.negotiatedMTU() != DefaultMTU {
		t.Fatal("incorrect QUIC client limit")
	}
	k := testCredentials()
	s = newSession(&wire{credentials: k, mode: quic, keys: trafficKeys(k.psk, nil, true, false)}, s.config, nil, nil)
	for _, id := range []byte{0, 1} {
		if id != 0 {
			s.acceptPath(id, nil, nil, now)
			s.activePaths |= 1 << id
			s.updateMTU()
		}
		p := s.paths[id]
		if p.warmup < quicGrowAfter || p.warmup >= 2*quicGrowAfter || s.wireSize() != initialSize {
			t.Fatal("incorrect QUIC server limit", id)
		}
		p.warmup = 1
		s.prepare(nil, p, outboundFrame{data: []byte{frameKeepalive}})
		if s.wireSize() != initialSize {
			t.Fatal("small packet ended the warmup")
		}
		s.prepare(nil, p, outboundFrame{data: s.probeFrame(1, initialSize)})
		if s.wireSize() != DefaultMTU {
			t.Fatal("QUIC path did not grow to the measured MTU")
		}
	}
}

func TestReconnectLiveStreams(t *testing.T) {
	for name, cfg := range map[string]Config{
		"raw":           {},
		"quic":          {Look: "quic"},
		"quic-no-renew": {Look: "quic", DisableRenewFlows: true},
	} {
		t.Run(name, func(t *testing.T) {
			var calls atomic.Int32
			client := testPair(t, cfg, func(network, address string, c *Conn) {
				calls.Add(1)
				echoHandler(network, address, c)
			}, func(c net.PacketConn, _ net.Addr) net.PacketConn { return &silentPath{PacketConn: c} })
			tcp, err := client.DialContext(context.Background(), "tcp", "example.org:443")
			if err != nil {
				t.Fatal(err)
			}
			defer tcp.Close()
			udp, err := client.DialContext(context.Background(), "udp", "example.org:53")
			if err != nil {
				t.Fatal(err)
			}
			defer udp.Close()
			exchange(t, tcp, 32<<10)
			exchange(t, udp, 512)
			tcp.mu.Lock()
			link := tcp.wire
			old := tcp.paths[0].conn.(*silentPath)
			old.silent.Store(true)
			tcp.mu.Unlock()
			exchange(t, tcp, 64<<10)
			exchange(t, udp, 1024)
			tcp.mu.Lock()
			changed := tcp.paths[0].conn != old
			resumed := tcp.wire == link
			tcp.mu.Unlock()
			if !changed || calls.Load() != 2 {
				t.Fatal("did not resume both destinations on a fresh link", calls.Load())
			}
			if resumed != (cfg.Look == "quic" && !cfg.DisableRenewFlows) {
				t.Fatal("unexpected session reuse", resumed)
			}
		})
	}
}

func TestProbeClock(t *testing.T) {
	var out direction
	out.add(false, delivery{sent: 8, received: 4})
	out.add(false, delivery{sent: 8, received: 12})
	if out.probability() != 5./18 {
		t.Fatal("late packets masked loss on another path")
	}
	s := newSession(&wire{keys: &keyPair{}}, Config{MTU: DefaultMTU}, nil, nil)
	p := s.paths[0]
	now := s.epoch.Add(time.Second)
	p.tx.sent(0, 1200, time.Second, now, true, false)
	rx := pathStats{epoch: s.epoch}
	rx.add(0, 1200, now)
	s.fields(rx.appendReport(nil, 0, now, DefaultMTU, s.wire.caps), now)
	// The next packet went on the same clock tick as the previous ACK.
	s.noteSend(p, now, 1200, false)
	p.probing.asked, p.probing.need, p.probing.doubt = 2, 4, 2
	p.probing.askedAt, p.probing.wait = now, 20*time.Millisecond
	later := now.Add(time.Second)
	if !s.unanswered(later, true).Equal(now) || !s.unanswered(later, false).IsZero() {
		t.Fatal("missed early doubt or declared the path dead")
	}
	s.arrived = now.Add(time.Millisecond)
	if !s.unanswered(later, true).IsZero() {
		t.Fatal("ignored delivery on a sibling path")
	}
}

func TestReconnectAnswered(t *testing.T) {
	client := testPair(t, Config{}, echoHandler, nil)
	c, err := client.DialContext(context.Background(), "tcp", "example.org:443")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	exchange(t, c, 2048)
	c.mu.Lock()
	client.dialer.Dial = func(ctx context.Context) (net.PacketConn, net.Addr, error) {
		<-ctx.Done()
		return nil, nil, ctx.Err()
	}
	p := c.paths[0]
	p.dead = true
	c.renewLink(c.epoch.Add(2*time.Second), c.epoch.Add(3*time.Second))
	started := c.plan.renew != nil
	c.mu.Unlock()
	if !started {
		t.Fatal("renewal did not start")
	}
	// The old path may answer before the replacement dialer even runs.
	// A new stream should then be able to use the original session.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	next, err := client.DialContext(ctx, "tcp", "example.org:443")
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	exchange(t, c, 2048)
	c.mu.Lock()
	defer c.mu.Unlock()
	if next.session != c.session || c.paths[0] != p || p.dead {
		t.Fatal("replaced an answering path")
	}
}
