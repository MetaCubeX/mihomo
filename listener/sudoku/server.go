package sudoku

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/metacubex/mihomo/adapter/inbound"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/common/pool"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	LC "github.com/metacubex/mihomo/listener/config"
	"github.com/metacubex/mihomo/listener/inner"
	"github.com/metacubex/mihomo/listener/sing"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/transport/socks5"
	"github.com/metacubex/mihomo/transport/sudoku"
	"github.com/metacubex/mihomo/transport/sudoku/tsudoku"
	"github.com/metacubex/mihomo/transport/sudoku/tsudoku/httpht"
	"github.com/metacubex/mihomo/transport/sudoku/tsudoku/session"

	"github.com/metacubex/http"
)

type Listener struct {
	listener  net.Listener
	addr      string
	closed    bool
	protoConf sudoku.ProtocolConfig
	tunnelSrv *sudoku.HTTPMaskTunnelServer
	fallback  string
	handler   *sing.ListenerHandler

	// sudoku v2, with Version 2
	packet net.PacketConn
	httpht *httpht.Server
	server *tsudoku.Server
}

// RawAddress implements C.Listener
func (l *Listener) RawAddress() string {
	return l.addr
}

// Address implements C.Listener
func (l *Listener) Address() string {
	switch {
	case l.listener != nil:
		return l.listener.Addr().String()
	case l.packet != nil: // sudoku v2 with udp-mode force
		return l.packet.LocalAddr().String()
	}
	return ""
}

// Close implements C.Listener
func (l *Listener) Close() error {
	l.closed = true
	var errs []error
	if l.listener != nil {
		errs = append(errs, l.listener.Close())
	}
	if l.packet != nil {
		errs = append(errs, l.packet.Close())
	}
	if l.httpht != nil {
		errs = append(errs, l.httpht.Close())
	}
	if l.server != nil {
		errs = append(errs, l.server.Close())
	}
	return errors.Join(errs...)
}

func (l *Listener) handleConn(conn net.Conn, tunnel C.Tunnel, additions ...inbound.Addition) {
	log.Debugln("[Sudoku] accepted %s", conn.RemoteAddr())
	handshakeConn := conn
	handshakeCfg := &l.protoConf
	closeConns := func() {
		_ = handshakeConn.Close()
		if handshakeConn != conn {
			_ = conn.Close()
		}
	}
	if l.tunnelSrv != nil {
		c, cfg, done, err := l.tunnelSrv.WrapConn(conn)
		if err != nil {
			closeConns()
			return
		}
		if done {
			return
		}
		if c != nil {
			handshakeConn = c
		}
		if cfg != nil {
			handshakeCfg = cfg
		}
	}

	if l.fallback != "" {
		if r, ok := handshakeConn.(interface{ IsHTTPMaskRejected() bool }); ok && r.IsHTTPMaskRejected() {
			fb, err := inner.HandleTcp(tunnel, l.fallback, "")
			if err != nil {
				closeConns()
				return
			}
			N.Relay(handshakeConn, fb)
			return
		}
	}

	cConn, meta, err := sudoku.ServerHandshake(handshakeConn, handshakeCfg)
	if err != nil {
		fallbackAddr := l.fallback
		var susp *sudoku.SuspiciousError
		isSuspicious := errors.As(err, &susp) && susp != nil && susp.Conn != nil
		if isSuspicious {
			log.Warnln("[Sudoku] suspicious handshake from %s: %v", conn.RemoteAddr(), err)
			if fallbackAddr != "" {
				fb, err := inner.HandleTcp(tunnel, fallbackAddr, "")
				if err == nil {
					relayToFallback(susp.Conn, conn, fb)
					return
				}
			}
		} else {
			log.Debugln("[Sudoku] handshake failed from %s: %v", conn.RemoteAddr(), err)
		}
		closeConns()
		return
	}
	cConn = wrapSessionConn(cConn)

	session, err := sudoku.ReadServerSession(cConn, meta)
	if err != nil {
		log.Warnln("[Sudoku] read session failed from %s: %v", conn.RemoteAddr(), err)
		_ = cConn.Close()
		if handshakeConn != conn {
			_ = conn.Close()
		}
		return
	}

	switch session.Type {
	case sudoku.SessionTypeUoT:
		l.handleUoTSession(session.Conn, tunnel, additions...)
	case sudoku.SessionTypeMultiplex:
		mux, err := sudoku.AcceptMultiplexServer(session.Conn)
		if err != nil {
			_ = session.Conn.Close()
			return
		}
		defer mux.Close()

		for {
			stream, target, err := mux.AcceptTCP()
			if err != nil {
				return
			}
			targetAddr := socks5.ParseAddr(target)
			if targetAddr == nil {
				_ = stream.Close()
				continue
			}
			// mux streams ignore deadlines, so the 200ms sniff peek of a server-speaks-first target would never end
			go l.handler.HandleSocket(targetAddr, N.NewDeadlineConn(stream), additions...)
		}
	default:
		targetAddr := socks5.ParseAddr(session.Target)
		if targetAddr == nil {
			log.Warnln("[Sudoku] invalid target from %s: %q", conn.RemoteAddr(), session.Target)
			_ = session.Conn.Close()
			return
		}
		l.handler.HandleSocket(targetAddr, session.Conn, additions...)
		//tunnel.HandleTCPConn(inbound.NewSocket(targetAddr, session.Conn, C.SUDOKU, additions...))
	}
}

func wrapSessionConn(conn net.Conn) net.Conn {
	// Sudoku uses framed reads. Keep mihomo's asynchronous peek deadlines from
	// interrupting a partially consumed frame and desynchronizing the session.
	return N.NewDeadlineConn(conn)
}

func (l *Listener) handleUoTSession(conn net.Conn, tunnel C.Tunnel, additions ...inbound.Addition) {
	writer := sudoku.NewUoTPacketConn(conn)
	reader := sudoku.NewUoTReader(conn)
	remoteAddr := conn.RemoteAddr()
	connID := utils.NewUUIDV4().String() // make a new SNAT key

	for {
		target, payload, err := reader.ReadDatagram()
		if err != nil {
			if !errors.Is(err, io.EOF) {
				log.Debugln("[Sudoku][UoT] session closed: %v", err)
			}
			_ = conn.Close()
			return
		}

		cPacket := &uotPacket{
			payload: payload,
			writer:  writer,
			rAddr:   remoteAddr,
		}
		cPacket.rAddr = N.NewCustomAddr(C.SUDOKU.String(), connID, cPacket.rAddr) // for tunnel's handleUDPConn
		tunnel.HandleUDPPacket(inbound.NewPacket(target, cPacket, C.SUDOKU, additions...))
	}
}

type uotPacket struct {
	payload []byte
	writer  *sudoku.UoTPacketConn
	rAddr   net.Addr
}

func (p *uotPacket) Data() []byte {
	return p.payload
}

func (p *uotPacket) WriteBack(b []byte, addr net.Addr) (int, error) {
	return p.writer.WriteTo(b, addr)
}

func (p *uotPacket) Drop() {
	_ = pool.Put(p.payload)
	p.payload = nil
}

func (p *uotPacket) LocalAddr() net.Addr {
	return p.rAddr
}

func relayToFallback(wrapper net.Conn, rawConn net.Conn, fallback net.Conn) {
	if wrapper != nil {
		if recorder, ok := wrapper.(interface{ GetBufferedAndRecorded() []byte }); ok {
			badData := recorder.GetBufferedAndRecorded()
			if len(badData) > 0 {
				_ = fallback.SetWriteDeadline(time.Now().Add(3 * time.Second))
				if _, err := io.Copy(fallback, bytes.NewReader(badData)); err != nil {
					_ = fallback.Close()
					_ = rawConn.Close()
					return
				}
				_ = fallback.SetWriteDeadline(time.Time{})
			}
		}
	}
	N.Relay(rawConn, fallback)
}

func New(config LC.SudokuServer, lc C.InboundListenConfig, tunnel C.Tunnel, additions ...inbound.Addition) (C.Listener, error) {
	if config.Version == 2 {
		return newV2(config, lc, tunnel, additions...)
	}
	if len(additions) == 0 {
		additions = []inbound.Addition{
			inbound.WithInName("DEFAULT-SUDOKU"),
			inbound.WithSpecialRules(""),
		}
	}

	// Using sing handler for sing-mux support
	h, err := sing.NewListenerHandler(sing.ListenerConfig{
		Tunnel:    tunnel,
		Type:      C.SUDOKU,
		Additions: additions,
		MuxOption: config.MuxOption,
	})
	if err != nil {
		return nil, err
	}

	l, err := lc.Listen(context.Background(), "tcp", config.Listen)
	if err != nil {
		return nil, err
	}

	tableType, err := sudoku.NormalizeTableType(config.TableType)
	if err != nil {
		_ = l.Close()
		return nil, err
	}

	defaultConf := sudoku.DefaultConfig()
	paddingRate := config.PaddingRate
	if paddingRate < 0 || paddingRate > 1 {
		_ = l.Close()
		return nil, fmt.Errorf("padding-rate %v is outside [0, 1]", paddingRate)
	}
	enablePureDownlink := sudoku.DerefBool(config.EnablePureDownlink, defaultConf.EnablePureDownlink)

	tables, err := sudoku.NewServerTablesWithCustomPatterns(sudoku.ServerAEADSeed(config.Key), tableType, config.CustomTable, config.CustomTables)
	if err != nil {
		_ = l.Close()
		return nil, err
	}

	handshakeTimeout := sudoku.DerefInt(config.HandshakeTimeoutSecond, defaultConf.HandshakeTimeoutSeconds)

	protoConf := sudoku.ProtocolConfig{
		Key:                     config.Key,
		AEADMethod:              defaultConf.AEADMethod,
		PaddingRate:             paddingRate,
		EnablePureDownlink:      enablePureDownlink,
		HandshakeTimeoutSeconds: handshakeTimeout,
		DisableHTTPMask:         config.DisableHTTPMask,
		HTTPMaskMode:            config.HTTPMaskMode,
		HTTPMaskPathRoot:        strings.TrimSpace(config.PathRoot),
	}
	if len(tables) == 1 {
		protoConf.Table = tables[0]
	} else {
		protoConf.Tables = tables
	}
	if config.AEADMethod != "" {
		protoConf.AEADMethod = config.AEADMethod
	}

	sl := &Listener{
		listener:  l,
		addr:      config.Listen,
		protoConf: protoConf,
		handler:   h,
		fallback:  strings.TrimSpace(config.Fallback),
	}
	if sl.fallback != "" {
		sl.tunnelSrv = sudoku.NewHTTPMaskTunnelServerWithFallback(&sl.protoConf)
	} else {
		sl.tunnelSrv = sudoku.NewHTTPMaskTunnelServer(&sl.protoConf)
	}

	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				if sl.closed {
					break
				}
				continue
			}
			go sl.handleConn(c, tunnel, additions...)
		}
	}()

	return sl, nil
}

// sudoku v2

func newV2(config LC.SudokuServer, lc C.InboundListenConfig, tunnel C.Tunnel, additions ...inbound.Addition) (*Listener, error) {
	if len(additions) == 0 {
		additions = []inbound.Addition{
			inbound.WithInName("DEFAULT-SUDOKU"),
			inbound.WithSpecialRules(""),
		}
	}
	if config.PaddingRate < 0 || config.PaddingRate > 1 {
		return nil, errors.New("sudoku: padding-rate is outside [0, 1]")
	}
	switch config.UDPMode {
	case "", "on", "off", "force":
	default:
		return nil, errors.New(`sudoku: udp-mode: "on", "off" or "force"`)
	}
	force := config.UDPMode == "force" // native UDP alone, no TCP
	switch {
	case force && !config.DisableHTTPMask:
		return nil, errors.New(`sudoku: httpmask comes over tcp, which a server with udp-mode force does not serve`)
	case force && config.Fallback != "":
		log.Warnln(`[Sudoku] fallback unused: a server with udp-mode force serves no tcp, and answers no invalid datagram`)
		config.Fallback = ""
	}

	h, err := sing.NewListenerHandler(sing.ListenerConfig{
		Tunnel:    tunnel,
		Type:      C.SUDOKU,
		Additions: additions,
		MuxOption: config.MuxOption,
	})
	if err != nil {
		return nil, err
	}

	users := make([]tsudoku.User, len(config.Users))
	for i, u := range config.Users {
		users[i] = tsudoku.User{Credential: u.Key, Name: u.Alias}
	}
	srv, err := tsudoku.NewServer(config.Key, users, config.PaddingRate)
	if err != nil {
		return nil, err
	}
	withUser := func(user string) []inbound.Addition {
		return append(append(make([]inbound.Addition, 0, len(additions)+1), additions...), inbound.WithInUser(user))
	}
	srv.HandleTCP = func(conn net.Conn, addr socks5.Addr, user string) {
		h.HandleSocket(addr, conn, withUser(user)...)
	}
	srv.HandleUDP = func(d tsudoku.Datagrams, user string) {
		handleDatagrams(d, tunnel, withUser(user)...)
	}
	var web http.Handler
	if config.Fallback != "" {
		addr, err := tsudoku.FallbackAddress(config.Fallback)
		if err != nil {
			return nil, err
		}
		srv.Fallback = func() (net.Conn, error) { return inner.HandleTcp(tunnel, addr, "") }
		if !config.DisableHTTPMask {
			if web, err = tsudoku.FallbackHandler(config.Fallback, srv.Fallback); err != nil {
				return nil, err
			}
		}
	}

	if force {
		pc, err := lc.ListenPacket(context.Background(), "udp", config.Listen)
		if err != nil {
			return nil, err
		}
		sl := &Listener{packet: pc, server: srv, addr: config.Listen}
		go serveUDP(srv, pc)
		return sl, nil
	}

	l, err := lc.Listen(context.Background(), "tcp", config.Listen)
	if err != nil {
		return nil, err
	}
	sl := &Listener{listener: l, server: srv, addr: config.Listen}
	if !config.DisableHTTPMask {
		pub, err := session.PublicKey(config.Key)
		if err != nil {
			_ = l.Close()
			return nil, err
		}
		sl.httpht = httpht.NewServer(pub, web)
		srv.ServeWeb(sl.httpht)
		go srv.Serve(sl.httpht)
	}
	if config.UDPMode != "off" { // on the same port
		pc, err := lc.ListenPacket(context.Background(), "udp", l.Addr().String())
		if err != nil {
			_ = sl.Close()
			return nil, err
		}
		sl.packet = pc
		go serveUDP(srv, pc)
	}
	go srv.Serve(l)
	return sl, nil
}

// serveUDP serves native UDP on pc until it is closed.
func serveUDP(srv *tsudoku.Server, pc net.PacketConn) {
	if err := srv.ServeUDP(pc); err != nil && !errors.Is(err, net.ErrClosed) {
		log.Debugln("[Sudoku] native udp at %s ends: %v", pc.LocalAddr(), err)
	}
}

// handleDatagrams hands the datagrams of an association to the tunnel
// until it fails.
func handleDatagrams(d tsudoku.Datagrams, tunnel C.Tunnel, additions ...inbound.Addition) {
	defer d.Close()
	var rAddr net.Addr = &net.UDPAddr{}
	if r, ok := d.(interface{ RemoteAddr() net.Addr }); ok {
		rAddr = r.RemoteAddr()
	}
	rAddr = N.NewCustomAddr(C.SUDOKU.String(), utils.NewUUIDV4().String(), rAddr) // a SNAT key per association
	for {
		msg, err := d.ReadDatagram()
		if err != nil {
			return
		}
		target := socks5.SplitAddr(msg)
		if target == nil {
			continue
		}
		payload := pool.Get(len(msg) - len(target)) // msg is reused by the next read
		copy(payload, msg[len(target):])
		tunnel.HandleUDPPacket(inbound.NewPacket(target, &packetV2{payload: payload, d: d, rAddr: rAddr}, C.SUDOKU, additions...))
	}
}

type packetV2 struct {
	payload []byte
	d       tsudoku.Datagrams
	rAddr   net.Addr
}

func (p *packetV2) Data() []byte {
	return p.payload
}

func (p *packetV2) WriteBack(b []byte, addr net.Addr) (int, error) {
	return tsudoku.NewPacketConn(p.d).WriteTo(b, addr)
}

func (p *packetV2) Drop() {
	_ = pool.Put(p.payload)
	p.payload = nil
}

func (p *packetV2) LocalAddr() net.Addr {
	return p.rAddr
}
