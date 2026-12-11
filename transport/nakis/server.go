package nakis

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/component/keepalive"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/tls"

	"github.com/metacubex/mihomo/transport/nakis/enc"
	"github.com/metacubex/mihomo/transport/nakis/mux"
	"github.com/metacubex/mihomo/transport/nakis/ws"
)

type ServerConfig struct {
	UUID             string
	TLS              bool
	TLSConfig        *tls.Config
	HandshakeTimeout time.Duration
	IdleTimeout      time.Duration
	ShutdownTimeout  time.Duration
	HalfCloseTimeout time.Duration
	MaxConns         int

	SendPack  int
	SendTail  int
	SendQuiet int

	UDP            bool
	UDPIdleTimeout time.Duration
	WSPath         string
	Mux            mux.Config
}

type Handler interface {
	HandleTCP(ctx context.Context, target string, conn net.Conn)
	HandleUDP(ctx context.Context, remote net.Addr, conn net.PacketConn)
}

type Server struct {
	cfg    ServerConfig
	sess   SessionConfig
	muxCfg mux.Config
	wsPath string
	enc    *enc.Server
	guard  *Guard

	slots chan struct{}
	mu    sync.Mutex
	conns map[net.Conn]*connMark
	down  bool

	wg       sync.WaitGroup
	turned   atomic.Int64
	turnNote atomic.Bool
	skewNote atomic.Bool
}

type connMark struct{ busy atomic.Bool }

func NewServer(cfg ServerConfig) (*Server, error) {
	id, err := ParseUUID(cfg.UUID)
	if err != nil {
		return nil, err
	}
	if cfg.TLS && cfg.TLSConfig == nil {
		return nil, errors.New("nakis: tls is on but no tls config")
	}
	cfg.SendPack = clampInt(cfg.SendPack, 1024, PackCap)
	cfg.SendTail = clampInt(cfg.SendTail, 0, cfg.SendPack-1)
	cfg.SendQuiet = clampInt(cfg.SendQuiet, 0, 64)
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = 10 * time.Second
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = 120 * time.Second
	}
	if cfg.ShutdownTimeout <= 0 {
		cfg.ShutdownTimeout = 20 * time.Second
	}
	if cfg.HalfCloseTimeout <= 0 {
		cfg.HalfCloseTimeout = 120 * time.Second
	}
	if cfg.MaxConns <= 0 {
		cfg.MaxConns = 4096
	}
	if cfg.UDPIdleTimeout <= 0 {
		cfg.UDPIdleTimeout = 300 * time.Second
	}
	if cfg.WSPath == "" {
		cfg.WSPath = "/nakis"
	}
	encServer, err := enc.ServerFor(id)
	if err != nil {
		return nil, err
	}
	return &Server{
		cfg:    cfg,
		muxCfg: cfg.Mux,
		wsPath: cfg.WSPath,
		enc:    encServer,
		guard:  NewGuard(id),
		sess: SessionConfig{
			SendPack:         cfg.SendPack,
			SendTail:         cfg.SendTail,
			SendQuiet:        cfg.SendQuiet,
			HalfCloseTimeout: cfg.HalfCloseTimeout,
			DrainWindow:      ServerDrain,
		},
		slots: make(chan struct{}, cfg.MaxConns),
		conns: map[net.Conn]*connMark{},
	}, nil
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

	var pause acceptPause
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if !pause.wait(ctx, err) {
				if ctx.Err() != nil {
					return nil
				}
				return err
			}
			continue
		}
		pause.reset()
		keepalive.TCPKeepAlive(conn)
		select {
		case s.slots <- struct{}{}:
		default:
			log.Warnln("[Nakis] already at the limit of %d connections, dropping new ones until some finish", s.cfg.MaxConns)
			_ = conn.Close()
			continue
		}
		if !s.track(conn) {
			<-s.slots
			_ = conn.Close()
			continue
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer s.untrack(conn)
			defer func() { <-s.slots }()
			s.handleConn(ctx, conn, h)
		}()
	}
}

type acceptPause struct{ d time.Duration }

func (p *acceptPause) reset() { p.d = 0 }

func (p *acceptPause) wait(ctx context.Context, err error) bool {
	if errors.Is(err, net.ErrClosed) {
		return false
	}
	if p.d == 0 {
		p.d = 5 * time.Millisecond
	} else {
		p.d = minDur(p.d*2, time.Second)
	}
	t := time.NewTimer(p.d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

func (s *Server) track(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.down {
		return false
	}
	s.conns[c] = &connMark{}
	return true
}

func (s *Server) untrack(c net.Conn) {
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
}

func (s *Server) closeIdle() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for c, m := range s.conns {
		if !m.busy.Load() {
			_ = c.Close()
		}
	}
}

func (s *Server) drain() {
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	s.closeIdle()
	select {
	case <-done:
		return
	case <-time.After(s.cfg.ShutdownTimeout):
		log.Warnln("[Nakis] some sessions were still running when the shutdown wait ran out; closing them")
	}
	s.mu.Lock()
	s.down = true
	for c := range s.conns {
		_ = c.Close()
	}
	s.mu.Unlock()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		log.Errorln("[Nakis] some connections did not stop even after being closed")
	}
}

func (s *Server) welcome(ctx context.Context, raw net.Conn) (*Tunnel, error) {
	_ = raw.SetReadDeadline(time.Now().Add(s.cfg.HandshakeTimeout))
	defer raw.SetReadDeadline(time.Time{})
	br := bufio.NewReaderSize(raw, 16<<10)
	head, err := br.Peek(4)
	if err != nil {
		return nil, err
	}
	bc := &bufConn{Conn: raw, r: br}
	if bytes.HasPrefix(head, []byte("NENC")) {
		_, _ = br.Discard(4)
		sc, err := s.enc.Handshake(bc)
		if err != nil {
			return nil, err
		}
		return WrapTunnel(sc, nil), nil
	}
	conn := net.Conn(bc)
	var bind []byte
	if head[0] == 0x16 && s.cfg.TLSConfig != nil {
		tc := tls.Server(bc, s.cfg.TLSConfig)
		hctx, cancel := context.WithTimeout(ctx, s.cfg.HandshakeTimeout)
		err := tc.HandshakeContext(hctx)
		cancel()
		if err != nil {
			return nil, fmt.Errorf("tls: %w", err)
		}
		bind, err = bindOf(tc.ConnectionState())
		if err != nil {
			return nil, err
		}
		br = bufio.NewReaderSize(tc, 16<<10)
		conn = &bufConn{Conn: tc, r: br}
	}
	if next, _ := br.Peek(4); bytes.HasPrefix(next, []byte("GET ")) {
		wc, err := ws.Accept(conn, br, s.wsPath)
		if err != nil {
			return nil, err
		}
		tun := WrapTunnel(wc, nil)
		tun.bind = bind
		return tun, nil
	}
	tun := WrapTunnel(conn, nil)
	tun.bind = bind
	return tun, nil
}
var errTurnedAway = errors.New("turned away")

func (s *Server) admit(mc *Tunnel) error {
	frame, _, err := mc.ReadFirst(s.cfg.IdleTimeout, minDur(s.cfg.HandshakeTimeout, 3*time.Second))
	if err != nil {
		return err
	}
	if frame == nil {
		s.refuse(errors.New("not a nakis frame"))
		mc.QuietClose()
		return errTurnedAway
	}
	var verdict error
	if len(frame) < ProofSize {
		verdict = ErrBadMac
	} else {
		verdict = s.guard.Accept(frame[:ProofSize], mc.bind)
	}
	if verdict != nil {
		PutBuf(frame)
		s.refuse(verdict)
		mc.QuietClose()
		return errTurnedAway
	}
	if len(frame) == ProofSize {
		PutBuf(frame)
		return nil
	}
	mc.Unread(frame, ProofSize)
	return nil
}

func (s *Server) refuse(err error) {
	s.turned.Add(1)
	if s.turnNote.CompareAndSwap(false, true) {
		time.AfterFunc(time.Minute, func() {
			n := s.turned.Swap(0)
			s.turnNote.Store(false)
			log.Warnln("[Nakis] turned away %d connection(s) in the last minute that didn't present a valid proof; if one of them is yours, check the uuid and the clock", n)
		})
	}
	var stale *StaleError
	if errors.As(err, &stale) && s.skewNote.CompareAndSwap(false, true) {
		log.Warnln("[Nakis] a client's clock is %v away from mine; the allowed gap is %v", stale.Skew.Round(time.Second), ProofWindow)
		time.AfterFunc(10*time.Second, func() { s.skewNote.Store(false) })
		return
	}
	log.Debugln("[Nakis] proof refused: %v", err)
}

func (s *Server) handleConn(ctx context.Context, raw net.Conn, h Handler) {
	defer raw.Close()
	defer func() {
		if r := recover(); r != nil {
			log.Errorln("[Nakis] handleConn panic: %v", r)
		}
	}()
	mark := s.markOf(raw)
	tun, err := s.welcome(ctx, raw)
	if err != nil {
		log.Debugln("[Nakis] handshake failed from %s: %v", raw.RemoteAddr(), err)
		return
	}
	defer tun.Close()
	if err := s.admit(tun); err != nil {
		return
	}

	for {
		_ = raw.SetReadDeadline(time.Now().Add(s.cfg.IdleTimeout))
		again, err := s.serveOne(ctx, tun, mark, h)
		mark.busy.Store(false)
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, ErrNap) && ctx.Err() == nil {
				log.Debugln("[Nakis] request ended from %s: %v", raw.RemoteAddr(), err)
			}
			return
		}
		if !again {
			return
		}
	}
}

func (s *Server) markOf(c net.Conn) *connMark {
	s.mu.Lock()
	defer s.mu.Unlock()
	if m := s.conns[c]; m != nil {
		return m
	}
	return &connMark{}
}

func readN(mc *Tunnel, n int) ([]byte, error) {
	buf := make([]byte, n)
	_, err := io.ReadFull(mc, buf)
	return buf, err
}

func (s *Server) serveOne(ctx context.Context, mc *Tunnel, mark *connMark, h Handler) (bool, error) {
	version, err := mc.ReadByte()
	if err != nil {
		return false, err
	}
	mark.busy.Store(true)
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	if version != HelloVersion {
		return false, fmt.Errorf("nakis: invalid protocol version 0x%x", version)
	}
	cmd, err := mc.ReadByte()
	if err != nil {
		return false, err
	}
	if cmd != CmdHug {
		return false, fmt.Errorf("nakis: unknown command 0x%x", cmd)
	}
	idLen, err := mc.ReadByte()
	if err != nil {
		return false, err
	}
	if idLen > 0 {
		if _, err := readN(mc, int(idLen)); err != nil {
			return false, err
		}
	}
	hostLen, err := mc.ReadByte()
	if err != nil {
		return false, err
	}
	if hostLen == 0 {
		return false, errors.New("nakis: connect host empty")
	}
	host, err := readN(mc, int(hostLen))
	if err != nil {
		return false, err
	}
	pb, err := readN(mc, 2)
	if err != nil {
		return false, err
	}
	_ = mc.SetReadDeadline(time.Time{})

	if string(host) == nudpHost {
		return s.serveNudp(ctx, mc, h), nil
	}
	target := net.JoinHostPort(string(host), strconv.Itoa(int(binary.BigEndian.Uint16(pb))))
	return s.serveTCP(ctx, mc, target, tlsLike(strconv.Itoa(int(binary.BigEndian.Uint16(pb)))), h), nil
}

func (s *Server) serveTCP(ctx context.Context, mc *Tunnel, target string, inner bool, h Handler) bool {
	ss := newSession(mc, false, target, nil, inner, &s.sess)
	ss.start()
	h.HandleTCP(ctx, target, N.NewDeadlineConn(ss))
	return ss.Reusable()
}

