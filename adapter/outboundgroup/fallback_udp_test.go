package outboundgroup

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/adapter/provider"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"

	"github.com/stretchr/testify/require"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type socks5Stub struct {
	ln              net.Listener
	port            int
	udpPC           net.PacketConn
	udpPort         int
	failUDP         atomic.Bool
	tcpConnectCount atomic.Int64
	udpAssocCount   atomic.Int64
	stopOnce        sync.Once
	done            chan struct{}
	wg              sync.WaitGroup
	mu              sync.Mutex
	conns           map[net.Conn]struct{}
}

func startSocks5Stub(t *testing.T, failUDP bool) *socks5Stub {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	_, portStr, err := net.SplitHostPort(ln.Addr().String())
	require.NoError(t, err)
	port, err := strconv.Atoi(portStr)
	require.NoError(t, err)

	udpPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	udpPort := udpPC.LocalAddr().(*net.UDPAddr).Port

	s := &socks5Stub{
		ln:      ln,
		port:    port,
		udpPC:   udpPC,
		udpPort: udpPort,
		done:    make(chan struct{}),
		conns:   make(map[net.Conn]struct{}),
	}
	s.failUDP.Store(failUDP)
	s.wg.Add(2)
	go s.serveUDP()
	go s.serve()
	t.Cleanup(s.close)
	return s
}

func (s *socks5Stub) close() {
	s.stopOnce.Do(func() {
		close(s.done)
		_ = s.ln.Close()
		_ = s.udpPC.Close()
		s.mu.Lock()
		for c := range s.conns {
			_ = c.Close()
		}
		s.mu.Unlock()
	})
	s.wg.Wait()
}

func (s *socks5Stub) serveUDP() {
	defer s.wg.Done()
	buf := make([]byte, 2048)
	for {
		n, peer, err := s.udpPC.ReadFrom(buf)
		if err != nil {
			return
		}
		if uPeer, ok := peer.(*net.UDPAddr); ok && uPeer.Port == s.udpPort {
			continue
		}
		_, _ = s.udpPC.WriteTo(buf[:n], peer)
	}
}

func (s *socks5Stub) resetCounts() {
	s.tcpConnectCount.Store(0)
	s.udpAssocCount.Store(0)
}

func (s *socks5Stub) serve() {
	defer s.wg.Done()
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			s.handle(c)
		}(conn)
	}
}

func (s *socks5Stub) handle(c net.Conn) {
	s.mu.Lock()
	s.conns[c] = struct{}{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.conns, c)
		s.mu.Unlock()
		_ = c.Close()
	}()
	r := bufio.NewReader(c)

	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(r, methods); err != nil {
		return
	}
	if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	var req [4]byte
	if _, err := io.ReadFull(r, req[:]); err != nil {
		return
	}
	switch req[3] {
	case 0x01:
		var ip [4]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return
		}
	case 0x04:
		var ip [16]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return
		}
	case 0x03:
		l, err := r.ReadByte()
		if err != nil {
			return
		}
		domain := make([]byte, l)
		if _, err := io.ReadFull(r, domain); err != nil {
			return
		}
	default:
		return
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(r, portBuf[:]); err != nil {
		return
	}

	switch req[1] {
	case 0x01:
		s.tcpConnectCount.Add(1)
		if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80}); err != nil {
			return
		}
		for {
			line, err := r.ReadString('\n')
			if err != nil || line == "\r\n" || line == "\n" {
				break
			}
		}
		_, _ = c.Write([]byte("HTTP/1.1 204 No Content\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"))
	case 0x03:
		s.udpAssocCount.Add(1)
		if s.failUDP.Load() {
			return
		}
		resp := []byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0}
		binary.BigEndian.PutUint16(resp[8:10], uint16(s.udpPort))
		if _, err := c.Write(resp); err != nil {
			return
		}
		_, _ = io.Copy(io.Discard, r)
	}
}

func newSocks5Proxy(t *testing.T, name string, port int, udp bool) C.Proxy {
	t.Helper()
	ss, err := outbound.NewSocks5(outbound.Socks5Option{
		Name:   name,
		Server: "127.0.0.1",
		Port:   port,
		UDP:    udp,
	})
	require.NoError(t, err)
	return adapter.NewProxy(ss)
}

func newTestFallbackGroup(t *testing.T, proxies []C.Proxy, clock *fakeClock, cooldown time.Duration) *Fallback {
	t.Helper()
	expected, err := utils.NewUnsignedRanges[uint16]("*")
	require.NoError(t, err)
	const probeURL = "http://192.0.2.2/probe"
	hc := provider.NewHealthCheck(proxies, probeURL, 3000, 0, true, expected)
	pd, err := provider.NewCompatibleProvider("test", proxies, hc)
	require.NoError(t, err)
	fb, err := NewFallback(
		GroupCommonOption{
			Name:           "test",
			URL:            probeURL,
			TestTimeout:    3000,
			MaxFailedTimes: 2,
		},
		FallbackOption{},
		adapter.NewProxy(outbound.NewDirect()),
		[]P.ProxyProvider{pd},
	)
	require.NoError(t, err)
	if clock != nil {
		fb.nowFn = clock.Now
	}
	if cooldown > 0 {
		fb.udpCooldown = cooldown
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	delays, err := fb.URLTest(ctx, probeURL, expected)
	require.NoError(t, err)
	require.Len(t, delays, len(proxies))
	for _, p := range proxies {
		require.True(t, p.AliveForTestUrl(probeURL), "proxy %s should be alive", p.Name())
	}
	return fb
}

func udpEchoErr(pc C.PacketConn, dst *net.UDPAddr, payload []byte) error {
	if err := pc.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return err
	}
	if _, err := pc.WriteTo(payload, dst); err != nil {
		return err
	}
	buf := make([]byte, 256)
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		return err
	}
	if string(buf[:n]) != string(payload) {
		return errors.New("udp echo payload mismatch")
	}
	return nil
}

func udpEcho(t *testing.T, pc C.PacketConn, dst *net.UDPAddr, payload []byte) {
	t.Helper()
	require.NoError(t, udpEchoErr(pc, dst, payload))
}

func testUDPMetadata() *C.Metadata {
	return &C.Metadata{
		NetWork: C.UDP,
		DstIP:   netip.MustParseAddr("192.0.2.1"),
		DstPort: 443,
	}
}

func testTCPMetadata() *C.Metadata {
	return &C.Metadata{
		NetWork: C.TCP,
		Host:    "192.0.2.2",
		DstIP:   netip.MustParseAddr("192.0.2.2"),
		DstPort: 80,
	}
}

type mockErrProxy struct {
	C.Proxy
	attempts atomic.Int64
	err      error
	cancelFn context.CancelFunc
}

func (m *mockErrProxy) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	m.attempts.Add(1)
	if m.cancelFn != nil {
		m.cancelFn()
	}
	return nil, m.err
}

func TestFallbackUDPFallbackAndTCPIsolation(t *testing.T) {
	stubA := startSocks5Stub(t, true)
	stubB := startSocks5Stub(t, false)
	clock := newFakeClock()
	fb := newTestFallbackGroup(t, []C.Proxy{
		newSocks5Proxy(t, "A", stubA.port, true),
		newSocks5Proxy(t, "B", stubB.port, true),
	}, clock, 30*time.Second)
	stubA.resetCounts()
	stubB.resetCounts()

	dst := &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 443}
	payload := []byte("test-marker")

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	pc, err := fb.ListenPacketContext(ctx, testUDPMetadata())
	cancel()
	require.NoError(t, err)
	udpEcho(t, pc, dst, payload)
	_ = pc.Close()

	require.Equal(t, int64(1), stubA.udpAssocCount.Load())
	require.Equal(t, int64(1), stubB.udpAssocCount.Load())

	for i := 0; i < 10; i++ {
		c, err := fb.DialContext(context.Background(), testTCPMetadata())
		require.NoError(t, err)
		_ = c.Close()
	}
	require.Equal(t, int64(10), stubA.tcpConnectCount.Load())
	require.Equal(t, int64(0), stubB.tcpConnectCount.Load())
	require.Equal(t, "A", fb.Now())
}

func TestFallbackUDPAdapterReportedError(t *testing.T) {
	stubA := startSocks5Stub(t, false)
	stubB := startSocks5Stub(t, false)
	wrappedA := &mockErrProxy{
		Proxy: newSocks5Proxy(t, "A", stubA.port, true),
		err:   errors.New("client hanshake error: SOCKS error: 5"),
	}
	fb := newTestFallbackGroup(t, []C.Proxy{
		wrappedA,
		newSocks5Proxy(t, "B", stubB.port, true),
	}, newFakeClock(), 30*time.Second)
	stubB.resetCounts()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	pc, err := fb.ListenPacketContext(ctx, testUDPMetadata())
	cancel()
	require.NoError(t, err)
	udpEcho(t, pc, &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 443}, []byte("rep5"))
	_ = pc.Close()

	require.Equal(t, int64(1), wrappedA.attempts.Load())
	require.Equal(t, int64(1), stubB.udpAssocCount.Load())
}

func TestFallbackUDPCooldownAndRecovery(t *testing.T) {
	stubA := startSocks5Stub(t, true)
	stubB := startSocks5Stub(t, false)
	clock := newFakeClock()
	fb := newTestFallbackGroup(t, []C.Proxy{
		newSocks5Proxy(t, "A", stubA.port, true),
		newSocks5Proxy(t, "B", stubB.port, true),
	}, clock, 30*time.Second)
	stubA.resetCounts()
	stubB.resetCounts()

	dst := &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 443}
	payload := []byte("cooldown")

	pc, err := fb.ListenPacketContext(context.Background(), testUDPMetadata())
	require.NoError(t, err)
	udpEcho(t, pc, dst, payload)
	_ = pc.Close()
	require.Equal(t, int64(1), stubA.udpAssocCount.Load())
	require.Equal(t, int64(1), stubB.udpAssocCount.Load())

	stubA.resetCounts()
	stubB.resetCounts()
	for i := 0; i < 20; i++ {
		pConn, err := fb.ListenPacketContext(context.Background(), testUDPMetadata())
		require.NoError(t, err)
		udpEcho(t, pConn, dst, payload)
		_ = pConn.Close()
	}
	require.Equal(t, int64(0), stubA.udpAssocCount.Load())
	require.Equal(t, int64(20), stubB.udpAssocCount.Load())

	clock.Advance(31 * time.Second)
	stubA.resetCounts()
	stubB.resetCounts()
	pc, err = fb.ListenPacketContext(context.Background(), testUDPMetadata())
	require.NoError(t, err)
	udpEcho(t, pc, dst, payload)
	_ = pc.Close()
	require.Equal(t, int64(1), stubA.udpAssocCount.Load())
	require.Equal(t, int64(1), stubB.udpAssocCount.Load())

	stubA.resetCounts()
	stubB.resetCounts()
	pc, err = fb.ListenPacketContext(context.Background(), testUDPMetadata())
	require.NoError(t, err)
	udpEcho(t, pc, dst, payload)
	_ = pc.Close()
	require.Equal(t, int64(0), stubA.udpAssocCount.Load())
	require.Equal(t, int64(1), stubB.udpAssocCount.Load())

	stubA.failUDP.Store(false)
	clock.Advance(31 * time.Second)
	stubA.resetCounts()
	stubB.resetCounts()
	pc, err = fb.ListenPacketContext(context.Background(), testUDPMetadata())
	require.NoError(t, err)
	udpEcho(t, pc, dst, payload)
	_ = pc.Close()
	require.Equal(t, int64(1), stubA.udpAssocCount.Load())
	require.Equal(t, int64(0), stubB.udpAssocCount.Load())

	fb.udpFailedMux.Lock()
	entry, ok := fb.udpFailedUntil["A"]
	cooling := ok && entry.until.After(clock.Now())
	fb.udpFailedMux.Unlock()
	require.False(t, cooling)
}

func TestFallbackUDPSelectedPreserved(t *testing.T) {
	stubA := startSocks5Stub(t, true)
	stubB := startSocks5Stub(t, false)
	fb := newTestFallbackGroup(t, []C.Proxy{
		newSocks5Proxy(t, "A", stubA.port, true),
		newSocks5Proxy(t, "B", stubB.port, true),
	}, newFakeClock(), 30*time.Second)
	fb.ForceSet("A")
	stubA.resetCounts()
	stubB.resetCounts()

	pc, err := fb.ListenPacketContext(context.Background(), testUDPMetadata())
	require.NoError(t, err)
	udpEcho(t, pc, &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 443}, []byte("fixed"))
	_ = pc.Close()

	require.Equal(t, "A", fb.Now())
	raw, err := fb.MarshalJSON()
	require.NoError(t, err)
	var state map[string]any
	require.NoError(t, json.Unmarshal(raw, &state))
	require.Equal(t, "A", state["fixed"])
	require.Equal(t, "A", state["now"])
}

func TestFallbackUDPAllFailAndTier2(t *testing.T) {
	stubA := startSocks5Stub(t, true)
	stubB := startSocks5Stub(t, true)
	clock := newFakeClock()
	fb := newTestFallbackGroup(t, []C.Proxy{
		newSocks5Proxy(t, "A", stubA.port, true),
		newSocks5Proxy(t, "B", stubB.port, true),
	}, clock, 30*time.Second)
	stubA.resetCounts()
	stubB.resetCounts()

	_, err := fb.ListenPacketContext(context.Background(), testUDPMetadata())
	require.Error(t, err)
	require.Equal(t, int64(1), stubA.udpAssocCount.Load())
	require.Equal(t, int64(1), stubB.udpAssocCount.Load())

	stubA.resetCounts()
	stubB.resetCounts()
	_, err = fb.ListenPacketContext(context.Background(), testUDPMetadata())
	require.Error(t, err)
	require.Equal(t, int64(1), stubA.udpAssocCount.Load())
	require.Equal(t, int64(1), stubB.udpAssocCount.Load())
}

func TestFallbackUDPContextCanceledSkipsCooldown(t *testing.T) {
	stubA := startSocks5Stub(t, false)
	stubB := startSocks5Stub(t, false)
	clock := newFakeClock()
	ctx, cancel := context.WithCancel(context.Background())
	wrappedA := &mockErrProxy{
		Proxy:    newSocks5Proxy(t, "A", stubA.port, true),
		err:      io.EOF,
		cancelFn: cancel,
	}
	fb := newTestFallbackGroup(t, []C.Proxy{
		wrappedA,
		newSocks5Proxy(t, "B", stubB.port, true),
	}, clock, 30*time.Second)
	stubB.resetCounts()

	_, err := fb.ListenPacketContext(ctx, testUDPMetadata())
	require.ErrorIs(t, err, context.Canceled)
	require.Equal(t, int64(1), wrappedA.attempts.Load())
	require.Equal(t, int64(0), stubB.udpAssocCount.Load())

	fb.udpFailedMux.Lock()
	entry, ok := fb.udpFailedUntil["A"]
	cooling := ok && entry.until.After(clock.Now())
	fb.udpFailedMux.Unlock()
	require.False(t, cooling)
}

func TestFallbackUDPSkipsNonUDPProxy(t *testing.T) {
	stubA := startSocks5Stub(t, true)
	stubB := startSocks5Stub(t, false)
	stubC := startSocks5Stub(t, false)
	fb := newTestFallbackGroup(t, []C.Proxy{
		newSocks5Proxy(t, "A", stubA.port, true),
		newSocks5Proxy(t, "B", stubB.port, false),
		newSocks5Proxy(t, "C", stubC.port, true),
	}, newFakeClock(), 30*time.Second)
	stubA.resetCounts()
	stubB.resetCounts()
	stubC.resetCounts()

	pc, err := fb.ListenPacketContext(context.Background(), testUDPMetadata())
	require.NoError(t, err)
	udpEcho(t, pc, &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 443}, []byte("skip-b"))
	_ = pc.Close()

	require.Equal(t, int64(1), stubA.udpAssocCount.Load())
	require.Equal(t, int64(0), stubB.udpAssocCount.Load())
	require.Equal(t, int64(1), stubC.udpAssocCount.Load())
}

func TestFallbackUDPConcurrentRace(t *testing.T) {
	stubA := startSocks5Stub(t, true)
	stubB := startSocks5Stub(t, false)
	fb := newTestFallbackGroup(t, []C.Proxy{
		newSocks5Proxy(t, "A", stubA.port, true),
		newSocks5Proxy(t, "B", stubB.port, true),
	}, newFakeClock(), 30*time.Second)

	errCh := make(chan error, 16*5)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for j := 0; j < 5; j++ {
				pc, err := fb.ListenPacketContext(context.Background(), testUDPMetadata())
				if err != nil {
					errCh <- err
					continue
				}
				chain := pc.Chains()
				_ = pc.Close()
				if len(chain) == 0 || chain[0] != "B" {
					errCh <- errors.New("expected UDP chain to start with B")
				}
			}
		}()
		go func() {
			defer wg.Done()
			for j := 0; j < 5; j++ {
				c, err := fb.DialContext(context.Background(), testTCPMetadata())
				if err != nil {
					errCh <- err
					continue
				}
				chain := c.Chains()
				_ = c.Close()
				if len(chain) == 0 || chain[0] != "A" {
					errCh <- errors.New("expected TCP chain to start with A")
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		require.NoError(t, err)
	}
	pc, err := fb.ListenPacketContext(context.Background(), testUDPMetadata())
	require.NoError(t, err)
	udpEcho(t, pc, &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 443}, []byte("race-echo"))
	_ = pc.Close()
	require.Equal(t, "A", fb.Now())
}

type funcListenProxy struct {
	C.Proxy
	fn func(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error)
}

func (f *funcListenProxy) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	return f.fn(ctx, metadata)
}

type closeTrackingPacketConn struct {
	C.PacketConn
	closed atomic.Bool
}

func (c *closeTrackingPacketConn) Close() error {
	c.closed.Store(true)
	return nil
}

func (c *closeTrackingPacketConn) AppendToChains(C.ProxyAdapter) {}

func TestFallbackUDPSelectedNonFirst(t *testing.T) {
	stubA := startSocks5Stub(t, false)
	stubB := startSocks5Stub(t, true)
	fb := newTestFallbackGroup(t, []C.Proxy{
		newSocks5Proxy(t, "A", stubA.port, true),
		newSocks5Proxy(t, "B", stubB.port, true),
	}, newFakeClock(), 30*time.Second)
	fb.ForceSet("B")
	stubA.resetCounts()
	stubB.resetCounts()

	pc, err := fb.ListenPacketContext(context.Background(), testUDPMetadata())
	require.NoError(t, err)
	require.Equal(t, "A", pc.Chains()[0])
	_ = pc.Close()
	require.Equal(t, int64(1), stubB.udpAssocCount.Load())
	require.Equal(t, int64(1), stubA.udpAssocCount.Load())
	require.Equal(t, "B", fb.Now())
	raw, err := fb.MarshalJSON()
	require.NoError(t, err)
	var state map[string]any
	require.NoError(t, json.Unmarshal(raw, &state))
	require.Equal(t, "B", state["fixed"])
}

func TestFallbackUDPCooldownTier2Order(t *testing.T) {
	stubA := startSocks5Stub(t, true)
	stubB := startSocks5Stub(t, true)
	clock := newFakeClock()
	var orderMu sync.Mutex
	var order []string
	record := func(name string, base C.Proxy) C.Proxy {
		return &funcListenProxy{
			Proxy: base,
			fn: func(ctx context.Context, m *C.Metadata) (C.PacketConn, error) {
				orderMu.Lock()
				order = append(order, name)
				orderMu.Unlock()
				return base.ListenPacketContext(ctx, m)
			},
		}
	}
	fb := newTestFallbackGroup(t, []C.Proxy{
		record("A", newSocks5Proxy(t, "A", stubA.port, true)),
		record("B", newSocks5Proxy(t, "B", stubB.port, true)),
	}, clock, 30*time.Second)

	genA := fb.beginUDPAttempt("A")
	fb.finishUDPAttempt("A", genA, false, clock.Now().Add(20*time.Second), false)
	genB := fb.beginUDPAttempt("B")
	fb.finishUDPAttempt("B", genB, false, clock.Now().Add(5*time.Second), false)

	_, err := fb.ListenPacketContext(context.Background(), testUDPMetadata())
	require.Error(t, err)
	require.Equal(t, []string{"B", "A"}, order)
}

func TestFallbackUDPNilMetadata(t *testing.T) {
	stubA := startSocks5Stub(t, false)
	fb := newTestFallbackGroup(t, []C.Proxy{
		newSocks5Proxy(t, "A", stubA.port, true),
	}, newFakeClock(), 30*time.Second)

	pc, err := fb.ListenPacketContext(context.Background(), nil)
	require.Nil(t, pc)
	require.Error(t, err)
}

func TestFallbackUDPNoUDPCapableProxy(t *testing.T) {
	stubA := startSocks5Stub(t, false)
	clock := newFakeClock()
	fb := newTestFallbackGroup(t, []C.Proxy{
		newSocks5Proxy(t, "A", stubA.port, false),
	}, clock, 30*time.Second)

	pc, err := fb.ListenPacketContext(context.Background(), testUDPMetadata())
	require.Nil(t, pc)
	require.ErrorContains(t, err, "no UDP-capable proxy available")

	fb.udpFailedMux.Lock()
	_, exists := fb.udpFailedUntil["A"]
	fb.udpFailedMux.Unlock()
	require.False(t, exists)
}

func TestFallbackUDPAbnormalReturns(t *testing.T) {
	stubA := startSocks5Stub(t, false)
	stubB := startSocks5Stub(t, false)
	stubC := startSocks5Stub(t, false)
	leaked := &closeTrackingPacketConn{}

	proxyA := &funcListenProxy{
		Proxy: newSocks5Proxy(t, "A", stubA.port, true),
		fn: func(ctx context.Context, m *C.Metadata) (C.PacketConn, error) {
			return nil, nil
		},
	}
	proxyB := &funcListenProxy{
		Proxy: newSocks5Proxy(t, "B", stubB.port, true),
		fn: func(ctx context.Context, m *C.Metadata) (C.PacketConn, error) {
			return leaked, errors.New("broken setup")
		},
	}
	fb := newTestFallbackGroup(t, []C.Proxy{
		proxyA,
		proxyB,
		newSocks5Proxy(t, "C", stubC.port, true),
	}, newFakeClock(), 30*time.Second)

	pc, err := fb.ListenPacketContext(context.Background(), testUDPMetadata())
	require.NoError(t, err)
	require.Equal(t, "C", pc.Chains()[0])
	_ = pc.Close()
	require.True(t, leaked.closed.Load())
}

func TestFallbackUDPHungCandidateSubTimeout(t *testing.T) {
	stubA := startSocks5Stub(t, false)
	stubB := startSocks5Stub(t, false)
	clock := newFakeClock()
	hungA := &funcListenProxy{
		Proxy: newSocks5Proxy(t, "A", stubA.port, true),
		fn: func(ctx context.Context, m *C.Metadata) (C.PacketConn, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}
	fb := newTestFallbackGroup(t, []C.Proxy{
		hungA,
		newSocks5Proxy(t, "B", stubB.port, true),
	}, clock, 30*time.Second)

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	pc, err := fb.ListenPacketContext(ctx, testUDPMetadata())
	require.NoError(t, err)
	require.Equal(t, "B", pc.Chains()[0])
	_ = pc.Close()

	fb.udpFailedMux.Lock()
	entry, ok := fb.udpFailedUntil["A"]
	cooling := ok && entry.until.After(clock.Now())
	fb.udpFailedMux.Unlock()
	require.True(t, cooling)
}

func TestFallbackUDPMetadataCloneWriteBack(t *testing.T) {
	stubA := startSocks5Stub(t, false)
	stubB := startSocks5Stub(t, false)
	dirtyIP := netip.MustParseAddr("198.51.100.99")
	goodIP := netip.MustParseAddr("203.0.113.42")
	var seenByB netip.Addr

	proxyA := &funcListenProxy{
		Proxy: newSocks5Proxy(t, "A", stubA.port, true),
		fn: func(ctx context.Context, m *C.Metadata) (C.PacketConn, error) {
			m.DstIP = dirtyIP
			return nil, io.EOF
		},
	}
	proxyB := &funcListenProxy{
		Proxy: newSocks5Proxy(t, "B", stubB.port, true),
		fn: func(ctx context.Context, m *C.Metadata) (C.PacketConn, error) {
			seenByB = m.DstIP
			m.DstIP = goodIP
			return &closeTrackingPacketConn{}, nil
		},
	}
	fb := newTestFallbackGroup(t, []C.Proxy{proxyA, proxyB}, newFakeClock(), 30*time.Second)

	meta := &C.Metadata{
		NetWork: C.UDP,
		Host:    "example.test",
		DstPort: 443,
	}
	pc, err := fb.ListenPacketContext(context.Background(), meta)
	require.NoError(t, err)
	_ = pc.Close()
	require.False(t, seenByB.IsValid())
	require.Equal(t, goodIP, meta.DstIP)
}

func TestFallbackUDPGenerationOrdering(t *testing.T) {
	stubA := startSocks5Stub(t, false)
	stubB := startSocks5Stub(t, false)
	clock := newFakeClock()

	gen1Started := make(chan struct{})
	releaseGen1 := make(chan struct{})
	var call atomic.Int64
	proxyA := &funcListenProxy{
		Proxy: newSocks5Proxy(t, "A", stubA.port, true),
		fn: func(ctx context.Context, m *C.Metadata) (C.PacketConn, error) {
			if call.Add(1) == 1 {
				close(gen1Started)
				<-releaseGen1
				return nil, io.EOF
			}
			return &closeTrackingPacketConn{}, nil
		},
	}
	fb := newTestFallbackGroup(t, []C.Proxy{
		proxyA,
		newSocks5Proxy(t, "B", stubB.port, true),
	}, clock, 30*time.Second)

	var wg sync.WaitGroup
	errCh := make(chan error, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		pc, err := fb.ListenPacketContext(context.Background(), testUDPMetadata())
		if err != nil {
			errCh <- err
			return
		}
		_ = pc.Close()
	}()

	<-gen1Started
	pc, err := fb.ListenPacketContext(context.Background(), testUDPMetadata())
	require.NoError(t, err)
	_ = pc.Close()

	close(releaseGen1)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		require.NoError(t, err)
	}

	fb.udpFailedMux.Lock()
	entry, ok := fb.udpFailedUntil["A"]
	cooling := ok && entry.until.After(clock.Now())
	fb.udpFailedMux.Unlock()
	require.False(t, cooling)
}

func TestFallbackUDPConcurrentSelectedRace(t *testing.T) {
	stubA := startSocks5Stub(t, true)
	stubB := startSocks5Stub(t, false)
	fb := newTestFallbackGroup(t, []C.Proxy{
		newSocks5Proxy(t, "A", stubA.port, true),
		newSocks5Proxy(t, "B", stubB.port, true),
	}, newFakeClock(), 30*time.Second)

	errCh := make(chan error, 4*80)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(5)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if j%2 == 0 {
					fb.ForceSet("A")
				} else {
					fb.ForceSet("B")
				}
			}
		}()
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				name := "A"
				if j%2 == 1 {
					name = "B"
				}
				if err := fb.Set(name); err != nil {
					errCh <- err
				}
			}
		}()
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				_ = fb.Now()
				if _, err := fb.MarshalJSON(); err != nil {
					errCh <- err
				}
			}
		}()
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				c, err := fb.DialContext(context.Background(), testTCPMetadata())
				if err != nil {
					errCh <- err
					continue
				}
				_ = c.Close()
			}
		}()
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				pc, err := fb.ListenPacketContext(context.Background(), testUDPMetadata())
				if err != nil {
					errCh <- err
					continue
				}
				_ = pc.Close()
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		require.NoError(t, err)
	}
}

func TestFallbackAttemptDeadline(t *testing.T) {
	base := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

	dl, ok := fallbackAttemptDeadline(base, base.Add(200*time.Millisecond), 2)
	require.True(t, ok)
	require.Equal(t, base.Add(100*time.Millisecond), dl)

	dl, ok = fallbackAttemptDeadline(base, base.Add(800*time.Microsecond), 2)
	require.True(t, ok)
	require.Equal(t, base.Add(400*time.Microsecond), dl)

	dl, ok = fallbackAttemptDeadline(base, base, 2)
	require.False(t, ok)
	require.True(t, dl.IsZero())

	dl, ok = fallbackAttemptDeadline(base, base.Add(-10*time.Millisecond), 2)
	require.False(t, ok)
	require.True(t, dl.IsZero())
}

func TestFallbackUDPInFlightPreventsEviction(t *testing.T) {
	clock := newFakeClock()
	stubA := startSocks5Stub(t, false)
	stubB := startSocks5Stub(t, false)
	proxyA := newSocks5Proxy(t, "A", stubA.port, true)
	proxyB := newSocks5Proxy(t, "B", stubB.port, true)
	fb := newTestFallbackGroup(t, []C.Proxy{proxyA, proxyB}, clock, 30*time.Second)

	oldGen := fb.beginUDPAttempt("A")
	fb.orderUDPCandidates([]C.Proxy{proxyB}, []C.Proxy{proxyB}, clock.Now())

	fb.udpFailedMux.Lock()
	entry, stillPresent := fb.udpFailedUntil["A"]
	fb.udpFailedMux.Unlock()
	require.True(t, stillPresent)
	require.Equal(t, 1, entry.inFlight)

	newGen := fb.beginUDPAttempt("A")
	fb.finishUDPAttempt("A", newGen, true, time.Time{}, false)
	fb.finishUDPAttempt("A", oldGen, false, clock.Now().Add(30*time.Second), false)

	fb.udpFailedMux.Lock()
	entry, stillPresent = fb.udpFailedUntil["A"]
	fb.udpFailedMux.Unlock()
	require.True(t, stillPresent)
	require.Equal(t, 0, entry.inFlight)
	require.False(t, entry.until.After(clock.Now()))
}

func TestFallbackUDPOldSuccessDoesNotClearNewFailure(t *testing.T) {
	clock := newFakeClock()
	stubA := startSocks5Stub(t, false)
	fb := newTestFallbackGroup(t, []C.Proxy{
		newSocks5Proxy(t, "A", stubA.port, true),
	}, clock, 30*time.Second)

	oldGen := fb.beginUDPAttempt("A")
	newGen := fb.beginUDPAttempt("A")
	expectedUntil := clock.Now().Add(30 * time.Second)

	fb.finishUDPAttempt("A", newGen, false, expectedUntil, false)
	fb.finishUDPAttempt("A", oldGen, true, time.Time{}, false)

	fb.udpFailedMux.Lock()
	entry, ok := fb.udpFailedUntil["A"]
	fb.udpFailedMux.Unlock()
	require.True(t, ok)
	require.Equal(t, newGen, entry.gen)
	require.Equal(t, expectedUntil, entry.until)
	require.Equal(t, 0, entry.inFlight)
}

func TestFallbackUDPCooldownTier2EqualExpiryOrder(t *testing.T) {
	stubA := startSocks5Stub(t, true)
	stubB := startSocks5Stub(t, true)
	clock := newFakeClock()
	var orderMu sync.Mutex
	var order []string
	record := func(name string, base C.Proxy) C.Proxy {
		return &funcListenProxy{
			Proxy: base,
			fn: func(ctx context.Context, m *C.Metadata) (C.PacketConn, error) {
				orderMu.Lock()
				order = append(order, name)
				orderMu.Unlock()
				return base.ListenPacketContext(ctx, m)
			},
		}
	}
	fb := newTestFallbackGroup(t, []C.Proxy{
		record("A", newSocks5Proxy(t, "A", stubA.port, true)),
		record("B", newSocks5Proxy(t, "B", stubB.port, true)),
	}, clock, 30*time.Second)

	sameExpiry := clock.Now().Add(15 * time.Second)
	genA := fb.beginUDPAttempt("A")
	fb.finishUDPAttempt("A", genA, false, sameExpiry, false)
	genB := fb.beginUDPAttempt("B")
	fb.finishUDPAttempt("B", genB, false, sameExpiry, false)

	_, err := fb.ListenPacketContext(context.Background(), testUDPMetadata())
	require.Error(t, err)
	require.Equal(t, []string{"A", "B"}, order)
}

func TestFallbackUDPSingleCandidateFailureIsolatesMetadata(t *testing.T) {
	stubA := startSocks5Stub(t, false)
	dirtyIP := netip.MustParseAddr("198.51.100.77")
	proxyA := &funcListenProxy{
		Proxy: newSocks5Proxy(t, "A", stubA.port, true),
		fn: func(ctx context.Context, m *C.Metadata) (C.PacketConn, error) {
			m.DstIP = dirtyIP
			return nil, io.EOF
		},
	}
	fb := newTestFallbackGroup(t, []C.Proxy{proxyA}, newFakeClock(), 30*time.Second)

	meta := &C.Metadata{
		NetWork: C.UDP,
		Host:    "single.test",
		DstPort: 443,
	}
	pc, err := fb.ListenPacketContext(context.Background(), meta)
	require.Nil(t, pc)
	require.ErrorIs(t, err, io.EOF)
	require.False(t, meta.DstIP.IsValid())
}

func TestFallbackUDPPanicReleasesInFlight(t *testing.T) {
	clock := newFakeClock()
	stubA := startSocks5Stub(t, false)
	stubB := startSocks5Stub(t, false)
	proxyB := newSocks5Proxy(t, "B", stubB.port, true)
	panickingA := &funcListenProxy{
		Proxy: newSocks5Proxy(t, "A", stubA.port, true),
		fn: func(ctx context.Context, m *C.Metadata) (C.PacketConn, error) {
			panic("boom")
		},
	}
	fb := newTestFallbackGroup(t, []C.Proxy{panickingA, proxyB}, clock, 30*time.Second)

	var recovered any
	func() {
		defer func() {
			recovered = recover()
		}()
		_, _ = fb.ListenPacketContext(context.Background(), testUDPMetadata())
	}()
	require.Equal(t, "boom", recovered)

	fb.udpFailedMux.Lock()
	entry, ok := fb.udpFailedUntil["A"]
	fb.udpFailedMux.Unlock()
	require.True(t, ok)
	require.Equal(t, 0, entry.inFlight)
	require.False(t, entry.until.After(clock.Now()))

	fb.orderUDPCandidates([]C.Proxy{proxyB}, []C.Proxy{proxyB}, clock.Now())
	fb.udpFailedMux.Lock()
	_, stillExists := fb.udpFailedUntil["A"]
	fb.udpFailedMux.Unlock()
	require.False(t, stillExists)
}
