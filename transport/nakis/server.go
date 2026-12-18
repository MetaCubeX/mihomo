package nakis

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/component/keepalive"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/tls"

	"github.com/metacubex/mihomo/transport/nakis/internal/autotune"
	"github.com/metacubex/mihomo/transport/nakis/internal/nmux"
	"github.com/metacubex/mihomo/transport/nakis/internal/protocol"
)

type ServerConfig struct {
	UUID             string
	TLSConfig        *tls.Config
	HandshakeTimeout time.Duration
	ShutdownTimeout  time.Duration
	MaxConns         int
	UOTIdleTimeout   time.Duration

	MaxStreams int
	Window     int
	MaxWindow  int
	SendPack   int
	SendTail   int
	ShapeUp    [][2]int
}

type Handler interface {
	HandleTCP(ctx context.Context, target string, conn net.Conn)
	HandleUDP(ctx context.Context, remote net.Addr, conn net.PacketConn)
}

type connMark struct {
	busy atomic.Int32
}

type Server struct {
	cfg     ServerConfig
	id      []byte
	tuner   *autotune.Machine
	muxOpts nmux.Options

	slots     chan struct{}
	hsSlots   chan struct{}
	streamMem atomic.Int64
	uotMem    atomic.Int64

	mu       sync.Mutex
	conns    map[net.Conn]*connMark
	sessions map[*nmux.Session]struct{}
	closing  bool
	wg       sync.WaitGroup
}

func NewServer(cfg ServerConfig) (*Server, error) {
	id, err := protocol.ParseUUID(cfg.UUID)
	if err != nil {
		return nil, err
	}
	if cfg.TLSConfig == nil {
		return nil, errors.New("nakis: tls config is required")
	}
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = handshakeTimeout
	}
	if cfg.ShutdownTimeout <= 0 {
		cfg.ShutdownTimeout = shutdownTimeout
	}
	if cfg.MaxConns <= 0 {
		cfg.MaxConns = maxConnsDefault
	}
	if cfg.UOTIdleTimeout <= 0 {
		cfg.UOTIdleTimeout = uotIdle
	}
	if cfg.MaxStreams == 0 {
		cfg.MaxStreams = DefaultMaxStreamsServer
	}
	if cfg.Window == 0 {
		cfg.Window = DefaultWindow
	}
	if cfg.MaxWindow == 0 {
		cfg.MaxWindow = DefaultMaxWindow
	}
	if cfg.SendPack == 0 {
		cfg.SendPack = DefaultSendPackServer
	}
	if cfg.SendTail == 0 {
		cfg.SendTail = DefaultSendTail
	}
	if err := checkShape(cfg.ShapeUp); err != nil {
		return nil, err
	}
	cfg.MaxStreams, cfg.Window, cfg.MaxWindow, cfg.SendPack, cfg.SendTail = clampStreamConfig(cfg.MaxStreams, cfg.Window, cfg.MaxWindow, cfg.SendPack, cfg.SendTail)
	s := &Server{
		cfg:      cfg,
		id:       id,
		slots:    make(chan struct{}, cfg.MaxConns),
		hsSlots:  make(chan struct{}, handshakeSlots),
		conns:    map[net.Conn]*connMark{},
		sessions: map[*nmux.Session]struct{}{},
	}
	s.tuner = autotune.New(boundsFor(cfg.MaxStreams, cfg.Window, cfg.MaxWindow, cfg.SendPack))
	s.muxOpts = buildMuxOptions(false, cfg.MaxStreams, cfg.Window, cfg.MaxWindow, cfg.SendPack, cfg.SendTail, cfg.ShapeUp, s.tuner)
	s.muxOpts.Budget = s.chargeMem
	return s, nil
}

func (s *Server) chargeMem(delta int64) bool {
	for {
		cur := s.streamMem.Load()
		next := cur + delta
		if next < 0 {
			next = 0
		}
		if delta > 0 && next > streamMemBudget {
			return false
		}
		if s.streamMem.CompareAndSwap(cur, next) {
			return true
		}
	}
}

func (s *Server) Serve(ctx context.Context, ln net.Listener, h Handler) error {
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
		case <-stop:
			return
		}
		_ = ln.Close()
	}()
	defer s.drain()

	var backoff time.Duration
	for {
		raw, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			if backoff == 0 {
				backoff = 5 * time.Millisecond
			} else if backoff *= 2; backoff > time.Second {
				backoff = time.Second
			}
			select {
			case <-time.After(backoff):
				continue
			case <-ctx.Done():
				return nil
			}
		}
		backoff = 0
		keepalive.TCPKeepAlive(raw)
		select {
		case s.slots <- struct{}{}:
		default:
			_ = raw.Close()
			continue
		}
		s.mu.Lock()
		if s.closing {
			s.mu.Unlock()
			<-s.slots
			_ = raw.Close()
			continue
		}
		mark := &connMark{}
		s.conns[raw] = mark
		s.mu.Unlock()
		s.wg.Add(1)
		go func(raw net.Conn, mark *connMark) {
			defer s.wg.Done()
			defer func() {
				s.mu.Lock()
				delete(s.conns, raw)
				s.mu.Unlock()
				<-s.slots
			}()
			s.handleConn(ctx, raw, mark, h)
		}(raw, mark)
	}
}

func (s *Server) drain() {
	s.mu.Lock()
	s.closing = true
	for sess := range s.sessions {
		sess.GoAway()
	}
	s.mu.Unlock()
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return
	case <-time.After(shutdownGrace):
	}
	s.closeIdle()
	select {
	case <-done:
		return
	case <-time.After(s.cfg.ShutdownTimeout):
		log.Warnln("[Nakis] shutdown wait timed out, closing remaining connections")
	}
	s.mu.Lock()
	for raw := range s.conns {
		_ = raw.Close()
	}
	s.mu.Unlock()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		log.Errorln("[Nakis] some connections did not stop after shutdown close")
	}
}

func (s *Server) closeIdle() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for raw, mark := range s.conns {
		if mark.busy.Load() == 0 {
			_ = raw.Close()
		}
	}
}

func (s *Server) handleConn(ctx context.Context, raw net.Conn, mark *connMark, h Handler) {
	defer raw.Close()
	select {
	case s.hsSlots <- struct{}{}:
	case <-ctx.Done():
		return
	}
	hsHeld := true
	defer func() {
		if hsHeld {
			<-s.hsSlots
		}
	}()
	deadline := time.Now().Add(s.cfg.HandshakeTimeout)
	_ = raw.SetDeadline(deadline)
	tc := tls.Server(raw, s.cfg.TLSConfig)
	if err := tc.HandshakeContext(ctx); err != nil {
		log.Debugln("[Nakis] tls handshake failed from %s: %v", raw.RemoteAddr(), err)
		return
	}
	bind, err := bindOf(tc.ConnectionState())
	if err != nil {
		return
	}
	peek := time.Now().Add(min(s.cfg.HandshakeTimeout, 3*time.Second))
	_ = tc.SetReadDeadline(peek)
	br := bufio.NewReaderSize(tc, 16<<10)
	var hello [protocol.AuthSize + 1]byte
	if _, err := io.ReadFull(br, hello[:]); err != nil || !protocol.CheckAuth(s.id, bind, hello[:]) {
		log.Debugln("[Nakis] auth rejected from %s", raw.RemoteAddr())
		_ = tc.Close()
		return
	}
	_ = tc.SetDeadline(time.Time{})
	if _, err := tc.Write([]byte{protocol.AuthVersion, 0}); err != nil {
		_ = tc.Close()
		return
	}
	<-s.hsSlots
	hsHeld = false
	ac := &authConn{Conn: tc, r: br}
	sess := nmux.ServerWith(ac, s.muxOpts)
	defer sess.Close()
	s.mu.Lock()
	s.sessions[sess] = struct{}{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.sessions, sess)
		s.mu.Unlock()
	}()
	var open atomic.Int32
	for {
		st, err := sess.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		if s.closing {
			s.mu.Unlock()
			_ = st.Abort()
			continue
		}
		if open.Add(1) > int32(s.cfg.MaxStreams) {
			open.Add(-1)
			s.mu.Unlock()
			_ = st.Abort()
			continue
		}
		mark.busy.Add(1)
		s.mu.Unlock()
		go func(st *nmux.Stream) {
			defer func() {
				open.Add(-1)
				s.mu.Lock()
				mark.busy.Add(-1)
				s.mu.Unlock()
				if r := recover(); r != nil {
					log.Errorln("[Nakis] stream panic: %v", r)
				}
			}()
			s.handleStream(ctx, st, h)
		}(st)
	}
}

func (s *Server) handleStream(ctx context.Context, st *nmux.Stream, h Handler) {
	defer st.Close()
	if st.Kind() != nmux.KindStream {
		_ = st.Abort()
		return
	}
	host, port, _, err := protocol.DecodeAddr(st.Addr())
	if err != nil {
		_, _ = st.Write(protocol.OopsBytes(0, "bad request"))
		_ = st.CloseWrite()
		return
	}
	if host == protocol.UoTHost {
		s.handleUoT(ctx, st, h)
		return
	}
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))
	cc := newCozyConn(st)
	h.HandleTCP(ctx, target, cc)
	_ = cc.Close()
}

func (s *Server) handleUoT(ctx context.Context, st *nmux.Stream, h Handler) {
	if s.uotMem.Add(uotStreamCost) > uotBudget {
		s.uotMem.Add(-uotStreamCost)
		_ = st.Abort()
		return
	}
	defer s.uotMem.Add(-uotStreamCost)
	pc := newServerUoTPacketConn(st, s.cfg.UOTIdleTimeout)
	h.HandleUDP(ctx, st.RemoteAddr(), pc)
	_ = pc.Close()
}
