package tsubasa

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/net/deadline"
)

const testPassword = "test streams over udp"

var (
	testOnce sync.Once
	testKeys *credentials
)

func testCredentials() *credentials {
	testOnce.Do(func() { testKeys = derive(testPassword) })
	return testKeys
}

func echoHandler(network, address string, conn *Conn) {
	defer conn.Close()
	if network == "tcp" {
		io.Copy(conn, conn)
		return
	}
	b := make([]byte, maxPacketSize)
	for {
		n, err := conn.Read(b)
		if err != nil {
			return
		}
		if _, err = conn.Write(b[:n]); err != nil {
			return
		}
	}
}

type message struct {
	data []byte
	from net.Addr
}

// Each endpoint is its own return address. Buffer whole datagrams so both
// sides can send a handshake flight before reading the peer's response.
type memoryPacketConn struct {
	*net.UDPAddr
	packets chan message
	closed  chan struct{}
	once    sync.Once
	read    deadline.PipeDeadline
	write   deadline.PipeDeadline
}

func newMemoryPacketConn(port int) *memoryPacketConn {
	return &memoryPacketConn{
		UDPAddr: &net.UDPAddr{IP: net.IP{192, 0, 2, 1}, Port: port},
		packets: make(chan message, 256),
		closed:  make(chan struct{}),
		read:    deadline.MakePipeDeadline(),
		write:   deadline.MakePipeDeadline(),
	}
}

func (c *memoryPacketConn) LocalAddr() net.Addr { return c }

func (c *memoryPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case <-c.closed:
		return 0, nil, net.ErrClosed
	case <-c.read.Wait():
		return 0, nil, os.ErrDeadlineExceeded
	case p := <-c.packets:
		return copy(b, p.data), p.from, nil
	}
}

func (c *memoryPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	peer := addr.(*memoryPacketConn)
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	case <-c.write.Wait():
		return 0, os.ErrDeadlineExceeded
	case <-peer.closed:
	case peer.packets <- message{data: bytes.Clone(b), from: c}:
	}
	return len(b), nil
}

func (c *memoryPacketConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.SetDeadline(time.Time{})
}

func (c *memoryPacketConn) SetDeadline(t time.Time) error {
	c.read.Set(t)
	c.write.Set(t)
	return nil
}

func (c *memoryPacketConn) SetReadDeadline(t time.Time) error {
	c.read.Set(t)
	return nil
}

func (c *memoryPacketConn) SetWriteDeadline(t time.Time) error {
	c.write.Set(t)
	return nil
}

func testPair(t *testing.T, config Config, handler Handler, wrap func(net.PacketConn, net.Addr) net.PacketConn, ports ...uint16) *Client {
	t.Helper()
	config.Password = testPassword
	serverConfig := Config{Password: testPassword, MTU: config.MTU, FEC: config.FEC}
	if err := serverConfig.Validate(); err != nil {
		t.Fatal(err)
	}
	server := &Server{config: serverConfig, keys: testCredentials(), handler: handler, used: make(map[[x25519KeySize]byte]time.Time)}
	listeners := make(map[uint16]*memoryPacketConn)
	for _, port := range append([]uint16{15300}, ports...) {
		pc := newMemoryPacketConn(int(port))
		listeners[port] = pc
		done := make(chan error, 1)
		go func() { done <- server.Serve(pc) }()
		t.Cleanup(func() {
			pc.Close()
			if err := <-done; !errors.Is(err, net.ErrClosed) {
				t.Error(err)
			}
		})
	}
	var clientPort atomic.Int32
	dial := func(ctx context.Context, target netip.AddrPort) (net.PacketConn, net.Addr, error) {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		pc := listeners[target.Port()]
		if pc == nil || pc.AddrPort() != target {
			return nil, nil, &net.AddrError{Err: "unknown test endpoint", Addr: target.String()}
		}
		var conn net.PacketConn = newMemoryPacketConn(int(clientPort.Add(1)))
		if wrap != nil {
			conn = wrap(conn, pc)
		}
		return conn, pc, nil
	}
	if config.DialPath == nil {
		config.DialPath = dial
	}
	primary := listeners[15300].AddrPort()
	dialServer := func(ctx context.Context) (net.PacketConn, net.Addr, error) {
		return dial(ctx, primary)
	}
	client, err := NewClient(config, []ServerDialer{{Dial: dialServer, Port: primary.Port()}})
	if err != nil {
		t.Fatal(err)
	}
	client.keys = testCredentials()
	t.Cleanup(func() { client.Close() })
	return client
}

func TestStreams(t *testing.T) {
	for name, config := range map[string]Config{
		"raw":        {},
		"obfs":       {Obfs: true, ObfsPrefix: "none"},
		"tls-prefix": {Obfs: true, ObfsPrefix: "tls", FEC: true},
		"quic":       {Look: "quic", LookName: "example.org"},
	} {
		t.Run(name, func(t *testing.T) {
			targets := make(chan string, 4)
			client := testPair(t, config, func(network, address string, c *Conn) {
				targets <- network + " " + address
				echoHandler(network, address, c)
			}, nil)
			conn, err := client.DialContext(context.Background(), "tcp", "example.org:443")
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			data := bytes.Repeat([]byte("tsubasa TCP\n"), 16000)
			if _, err := conn.Write(data); err != nil {
				t.Fatal(err)
			}
			if err := conn.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(conn)
			if err != nil || !bytes.Equal(got, data) {
				t.Fatalf("TCP read %d of %d, %v", len(got), len(data), err)
			}
			if v := <-targets; v != "tcp example.org:443" {
				t.Fatal(v)
			}
			pc, err := client.ListenPacket(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()
			for _, addr := range []string{"127.0.0.1:53", "[::1]:5353"} {
				dst := net.UDPAddrFromAddrPort(netip.MustParseAddrPort(addr))
				for _, size := range []int{0, 72, 1200, 4800} {
					data := bytes.Repeat([]byte{0x1c}, size)
					pc.SetDeadline(time.Now().Add(3 * time.Second))
					if n, err := pc.WriteTo(data, dst); err != nil || n != size {
						t.Fatalf("WriteTo: %d %v", n, err)
					}
					buf := make([]byte, maxPacketSize)
					n, from, err := pc.ReadFrom(buf)
					if err != nil || from.String() != addr || !bytes.Equal(buf[:n], data) {
						t.Fatalf("UDP read %d of %d from %v, %v", n, size, from, err)
					}
				}
				if v := <-targets; v != "udp "+addr {
					t.Fatal(v)
				}
			}
			pc.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
			if _, _, err := pc.ReadFrom(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("deadline: %v", err)
			}
		})
	}
}

func TestReconnect(t *testing.T) {
	client := testPair(t, Config{}, echoHandler, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := client.DialContext(ctx, "tcp", "example.org:443")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	old := c.paths[0].conn
	old.Close()
	select {
	case <-c.stopped:
	case <-ctx.Done():
		t.Fatal("closed socket did not stop session")
	}
	next, err := client.DialContext(ctx, "udp", "example.org:53")
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	if next.paths[0].conn == old {
		t.Fatal("old socket reused")
	}
	next.SetDeadline(time.Now().Add(time.Second))
	if _, err = next.Write([]byte("udp")); err != nil {
		t.Fatal(err)
	}
	var response [3]byte
	if n, err := next.Read(response[:]); err != nil || n != 3 || string(response[:]) != "udp" {
		t.Fatal(n, err)
	}
}

func TestCloseReleasesPeer(t *testing.T) {
	accepted := make(chan *Conn, 1)
	client := testPair(t, Config{}, func(_, _ string, c *Conn) {
		accepted <- c
	}, nil)
	c, err := client.DialContext(context.Background(), "tcp", "example.org:443")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	select {
	case peer := <-accepted:
		defer peer.Close()
		client.Close()
		select {
		case <-peer.done:
		case <-time.After(time.Second):
			t.Fatal("session was not released by the server")
		}
	case <-time.After(time.Second):
		t.Fatal("no connection received")
	}
}

func TestHandshakeCancellation(t *testing.T) {
	start := make(chan struct{}, 1)
	a, b := newMemoryPacketConn(1), newMemoryPacketConn(2)
	b.packets = make(chan message)
	defer b.Close()
	dial := func(ctx context.Context) (net.PacketConn, net.Addr, error) {
		return &blockedWriter{a, start}, b, nil
	}
	client, err := NewClient(Config{Password: testPassword}, []ServerDialer{{Dial: dial}})
	if err != nil {
		t.Fatal(err)
	}
	client.keys = testCredentials()
	defer client.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := client.DialContext(ctx, "tcp", "example.org:80")
		done <- err
	}()
	<-start
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("blocked handshake survived cancellation")
	}
}

func TestUDPIdle(t *testing.T) {
	client := testPair(t, Config{}, func(_, _ string, c *Conn) {
		c.mu.Lock()
		c.expire(c.active.Add(idleTimeout + time.Second))
		c.mu.Unlock()
	}, nil)
	c, err := client.DialContext(context.Background(), "udp", "example.org:53")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := c.ReadDatagram(); err != io.EOF {
		t.Fatalf("idle UDP flow: %v", err)
	}
}

func TestSiteFallback(t *testing.T) {
	site := newMemoryPacketConn(443)
	site.IP = net.IPv4(192, 0, 2, 2)
	defer site.Close()
	s := &Server{keys: testCredentials(), config: Config{
		LookSite: site.String(),
		DialLookSite: func(context.Context, string) (net.PacketConn, net.Addr, error) {
			return newMemoryPacketConn(1000), site, nil
		},
	}}
	a := &endpoint{Server: s, pc: newMemoryPacketConn(15300)}
	b := &endpoint{Server: s, pc: newMemoryPacketConn(15301)}
	a.register(true)
	b.register(true)
	defer a.register(false)
	defer b.register(false)
	// Both ports are driven synchronously. A pause while processing one
	// Initial must not rate-limit the rest of the test flight.
	handle := func(e *endpoint, p []byte, addr net.Addr) {
		e.trials.debt[trialInitial] = 0
		e.handle(p, addr)
	}
	visitor := newMemoryPacketConn(2000)
	defer visitor.Close()
	dcid := randomBytes(8)
	keys := initialSecret(dcid, true)
	large := keys.sealSize(dcid, nil, nil, 0, cryptoFrame(nil, 0, []byte{1}), maxInitialSize+1)
	handle(a, large, visitor)
	if len(s.initials) != 0 {
		t.Fatal("retained an oversized incomplete Initial")
	}
	var flight [maxInitialHeld + 1][]byte
	for i := range flight {
		flight[i] = keys.seal(dcid, nil, uint64(i+1), cryptoFrame(nil, 0, []byte{1}))
	}
	// A flight split across two ports still has one eight-datagram limit.
	for _, p := range flight[:maxInitialHeld] {
		handle(a, p, visitor)
	}
	s.mu.RLock()
	visitors := len(s.visitors)
	s.mu.RUnlock()
	if visitors != 0 {
		t.Fatal("incomplete flight released too early")
	}
	handle(b, flight[maxInitialHeld], visitor)
	site.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 2048)
	for i, initial := range flight {
		n, _, err := site.ReadFrom(buf)
		if err != nil || !bytes.Equal(buf[:n], initial) {
			t.Fatal("missing Initial", i, err)
		}
	}
	// An unknown version may start a flow only with a full-size long header.
	other := newMemoryPacketConn(2001)
	defer other.Close()
	initial := flight[0]
	be.PutUint32(initial[1:], quicVersion2)
	handle(a, initial[:1199], other)
	handle(a, initial, other)
	n, _, err := site.ReadFrom(buf)
	if err != nil || !bytes.Equal(buf[:n], initial) {
		t.Fatal("unexpected long header fallback", n, err)
	}
}

func TestUserRotation(t *testing.T) {
	old := Peer{Username: "alice", Password: testPassword}
	next := Peer{Username: old.Username, Password: "replacement password"}
	in := make(chan *Conn, 2)
	srv, err := NewServer(Config{Users: map[string]string{old.Username: old.Password}, Peers: []Peer{next}}, func(_, _ string, c *Conn) {
		in <- c
		echoHandler("tcp", "", c)
	})
	if err != nil {
		t.Fatal(err)
	}
	pc := newMemoryPacketConn(15300)
	done := make(chan error, 1)
	go func() { done <- srv.Serve(pc) }()
	t.Cleanup(func() {
		pc.Close()
		if err := <-done; !errors.Is(err, net.ErrClosed) {
			t.Error(err)
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	open := func(user Peer, port int) (*Conn, *Conn) {
		t.Helper()
		client, err := NewClient(Config{Password: user.Password}, []ServerDialer{{Dial: func(context.Context) (net.PacketConn, net.Addr, error) {
			return newMemoryPacketConn(port), pc, nil
		}}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { client.Close() })
		c, err := client.DialContext(ctx, "tcp", "example.org:443")
		if err != nil {
			t.Fatal(err)
		}
		exchange(t, c, 128)
		select {
		case accepted := <-in:
			if accepted.User() != user.Username {
				t.Fatal(accepted.User())
			}
			return c, accepted
		case <-ctx.Done():
			t.Fatal(ctx.Err())
			return nil, nil
		}
	}
	_, previous := open(old, 2001)
	current, active := open(next, 2002)
	if err := srv.UpdateUsers(nil, nil, old, old); err == nil {
		t.Fatal("accepted a duplicate password")
	}
	if !srv.accepts(previous.identity) || !srv.accepts(active.identity) {
		t.Fatal("invalid update changed active credentials")
	}
	old.Refuse = "retired"
	if err := srv.UpdateUsers(nil, nil, next, old); err != nil {
		t.Fatal(err)
	}
	select {
	case <-previous.done:
	default:
		t.Fatal("old credential kept its session")
	}
	if retired := srv.users.Load().byPeer[old]; retired == nil || srv.accepts(retired) || !srv.accepts(active.identity) {
		t.Fatal("refusal must affect only one credential")
	}
	exchange(t, current, 128)
	if err := srv.UpdateUsers(nil, map[string]string{next.Username: "disabled"}, next, old); err != nil {
		t.Fatal(err)
	}
	if srv.accepts(active.identity) {
		t.Fatal("account refusal left an active credential")
	}
}

func TestUDPFlowReuse(t *testing.T) {
	accepted := make(chan net.Conn, 2)
	client := testPair(t, Config{}, func(_, _ string, c *Conn) {
		accepted <- c
		echoHandler("udp", "example.org:53", c)
	}, nil)
	pc, err := client.ListenPacket(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	dst := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 53}
	pc.SetDeadline(time.Now().Add(3 * time.Second))
	for i := 0; i < 2; i++ {
		if _, err = pc.WriteTo([]byte("a"), dst); err != nil {
			t.Fatal(err)
		}
		if n, _, err := pc.ReadFrom(make([]byte, 1)); err != nil || n != 1 {
			t.Fatal(n, err)
		}
		serverConn := <-accepted
		serverConn.Close()
		deadline := time.Now().Add(time.Second)
		for {
			pc.mu.Lock()
			count := len(pc.flows)
			pc.mu.Unlock()
			if count == 0 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("server FIN retained stale UDP flow")
			}
			time.Sleep(time.Millisecond)
		}
	}
}
