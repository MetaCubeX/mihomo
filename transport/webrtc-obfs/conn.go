package webrtcobfs

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	migrationAliasGrace = 15 * time.Second
	stunIPGraceWindow   = 5 * time.Second
	maxSessions         = 4096
)

var errClosed = errors.New("webrtcobfs: connection closed")

// ServerConfig configures a zero-dep RFC 7983 WebRTC PacketConn server wrapper.
type ServerConfig struct {
	Strict      bool
	STUNSecrets []string
}

// ClientConfig configures a zero-dep RFC 7983 WebRTC PacketConn client wrapper.
type ClientConfig struct {
	STUNSecret string
}

type serverSession struct {
	mu         sync.Mutex
	dtls       *dtlsLiteServer
	keys       atomic.Pointer[srtpKeyPair]
	media      rtpState
	iceUser    string
	remoteAddr atomic.Value // net.Addr
	lastSeenNs atomic.Int64
	active     atomic.Bool
}

type migrationAlias struct {
	sess    *serverSession
	untilNs int64
}

// ServerPacketConn wraps a net.PacketConn with zero-dep STUN + DTLS 1.2 + SRTP framing.
type ServerPacketConn struct {
	net.PacketConn
	strict       bool
	secrets      []string
	cookieSecret [32]byte

	sessions     sync.Map // addrStr -> *serverSession
	userSessions sync.Map // iceUser -> *serverSession
	staleAliases sync.Map // oldAddrStr -> migrationAlias
	stunAuthIPs  sync.Map // ip -> int64 unix nano
	sessCount    atomic.Int64

	closeOnce sync.Once
	closeCh   chan struct{}
}

// WrapServerPacketConnWithConfig returns a zero-dep RFC 7983 server wrapper around conn.
func WrapServerPacketConnWithConfig(conn net.PacketConn, cfg ServerConfig) *ServerPacketConn {
	s := &ServerPacketConn{
		PacketConn: conn,
		strict:     cfg.Strict,
		secrets:    append([]string(nil), cfg.STUNSecrets...),
		closeCh:    make(chan struct{}),
	}
	_, _ = rand.Read(s.cookieSecret[:])
	go s.cleanupLoop()
	return s
}

func (s *ServerPacketConn) cleanupLoop() {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-s.closeCh:
			return
		case <-t.C:
			nowNs := time.Now().UnixNano()
			s.staleAliases.Range(func(k, v any) bool {
				if a, ok := v.(migrationAlias); ok && nowNs > a.untilNs {
					s.staleAliases.Delete(k)
				}
				return true
			})
			s.sessions.Range(func(k, v any) bool {
				sess := v.(*serverSession)
				if nowNs-sess.lastSeenNs.Load() > int64(3*time.Minute) {
					if s.sessions.CompareAndDelete(k, sess) {
						s.sessCount.Add(-1)
						if sess.iceUser != "" {
							s.userSessions.CompareAndDelete(sess.iceUser, sess)
						}
					}
				}
				return true
			})
		}
	}
}

func (s *ServerPacketConn) getOrCreate(addr net.Addr) *serverSession {
	key := addr.String()
	if v, ok := s.sessions.Load(key); ok {
		return v.(*serverSession)
	}
	if s.sessCount.Load() >= maxSessions {
		return nil
	}
	sess := &serverSession{}
	sess.media.init()
	sess.remoteAddr.Store(addr)
	sess.lastSeenNs.Store(time.Now().UnixNano())
	if actual, loaded := s.sessions.LoadOrStore(key, sess); loaded {
		return actual.(*serverSession)
	}
	s.sessCount.Add(1)
	return sess
}

func (s *ServerPacketConn) lookupWrite(addrStr string, nowNs int64) (*serverSession, net.Addr) {
	if v, ok := s.sessions.Load(addrStr); ok {
		return v.(*serverSession), nil
	}
	if v, ok := s.staleAliases.Load(addrStr); ok {
		a := v.(migrationAlias)
		if nowNs <= a.untilNs && a.sess != nil {
			if r, ok := a.sess.remoteAddr.Load().(net.Addr); ok {
				return a.sess, r
			}
			return a.sess, nil
		}
		s.staleAliases.Delete(addrStr)
	}
	return nil, nil
}

func (s *ServerPacketConn) verifySTUN(m *stunMsg) (string, bool) {
	for _, sec := range s.secrets {
		if m.verifyIntegrity(sec) {
			return sec, true
		}
	}
	return "", false
}

func (s *ServerPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	var buf [2048]byte
	for {
		n, addr, err := s.PacketConn.ReadFrom(buf[:])
		if err != nil {
			return 0, addr, err
		}
		if n == 0 {
			continue
		}
		raw := buf[:n]
		fb := raw[0]
		nowNs := time.Now().UnixNano()

		// 1. STUN (0..3)
		if isSTUNPacket(raw) {
			m, err := parseSTUN(raw)
			if err != nil || m.msgType != stunTypeBindingRequest {
				continue
			}
			sec, ok := s.verifySTUN(&m)
			if s.strict && len(s.secrets) > 0 && !ok {
				continue
			}
			udpAddr, _ := addr.(*net.UDPAddr)
			if udpAddr == nil {
				continue
			}
			key := addr.String()
			var sess *serverSession
			if ok && m.username != "" {
				if v, found := s.userSessions.Load(m.username); found {
					ex := v.(*serverSession)
					if ex.keys.Load() != nil {
						oldAddr, _ := ex.remoteAddr.Load().(net.Addr)
						oldKey := ""
						if oldAddr != nil {
							oldKey = oldAddr.String()
						}
						ex.remoteAddr.Store(addr)
						ex.lastSeenNs.Store(nowNs)
						if oldKey != key {
							s.staleAliases.Delete(key)
							if prev, loaded := s.sessions.Swap(key, ex); !loaded {
								s.sessCount.Add(1)
							} else if prev.(*serverSession) != ex {
								// evicted an unrelated session at key
							}
							if oldKey != "" && s.sessions.CompareAndDelete(oldKey, ex) {
								s.sessCount.Add(-1)
								s.staleAliases.Store(oldKey, migrationAlias{
									sess:    ex,
									untilNs: nowNs + int64(migrationAliasGrace),
								})
							}
						}
						sess = ex
					}
				}
			}
			if sess == nil {
				sess = s.getOrCreate(addr)
				if sess == nil {
					continue
				}
				if ok {
					s.stunAuthIPs.Store(udpAddr.IP.String(), nowNs)
					if m.username != "" {
						sess.mu.Lock()
						sess.iceUser = m.username
						sess.mu.Unlock()
						s.userSessions.Store(m.username, sess)
					}
				}
			}
			resp := buildSTUNBindingResponse(m.txID, udpAddr, sec)
			_, _ = s.PacketConn.WriteTo(resp, addr)
			continue
		}

		// 2. DTLS (20..63)
		if isDTLSRecord(raw) {
			key := addr.String()
			v, exists := s.sessions.Load(key)
			if !exists && s.strict && len(s.secrets) > 0 {
				if u, ok := addr.(*net.UDPAddr); ok {
					if ts, ok2 := s.stunAuthIPs.Load(u.IP.String()); ok2 && nowNs-ts.(int64) <= int64(stunIPGraceWindow) {
						v = s.getOrCreate(addr)
						exists = v != nil
					}
				}
				if !exists {
					continue
				}
			}
			var sess *serverSession
			if v != nil {
				sess = v.(*serverSession)
			} else {
				sess = s.getOrCreate(addr)
			}
			if sess == nil {
				continue
			}
			sess.lastSeenNs.Store(nowNs)
			sess.remoteAddr.Store(addr)

			sess.mu.Lock()
			if sess.dtls == nil {
				sess.dtls = newDTLSLiteServer(s.cookieSecret)
			}
			replies, err := sess.dtls.handle(key, raw)
			done := sess.dtls.done
			keys := sess.dtls.keys
			if done && keys != nil {
				sess.keys.Store(keys)
				sess.active.Store(true)
			}
			sess.mu.Unlock()
			if err != nil {
				continue
			}
			for _, r := range replies {
				_, _ = s.PacketConn.WriteTo(r, addr)
			}
			continue
		}

		// 3. SRTP (128..191)
		if fb >= 0x80 && fb <= 0xBF {
			v, ok := s.sessions.Load(addr.String())
			if !ok {
				continue
			}
			sess := v.(*serverSession)
			kp := sess.keys.Load()
			if kp == nil {
				continue
			}
			pt := raw[1] & 0x7F
			if pt >= 72 && pt <= 78 || (raw[1] >= 200 && raw[1] <= 206) {
				sess.lastSeenNs.Store(nowNs)
				continue
			}
			nDec, decOK := unwrapRTP(p, raw, kp.rx, &sess.media.fragReasm, nowNs)
			if !decOK {
				continue
			}
			sess.lastSeenNs.Store(nowNs)
			sess.remoteAddr.Store(addr)
			if nDec > 0 {
				return nDec, addr, nil
			}
			continue
		}

		if !s.strict && (fb >= 0xC0 || (fb >= 0x40 && fb <= 0x7F)) {
			copy(p, raw)
			return n, addr, nil
		}
	}
}

func writeWrapped(conn net.PacketConn, addr net.Addr, p []byte, media *rtpState, tx *srtpContext) error {
	now := time.Now()
	if len(p) > maxRTPFragPayload {
		if chunks := splitRTPPayload(p, maxRTPFragPayload); len(chunks) >= 2 {
			fid := uint8(atomic.AddUint32(&media.fragSeq, 1))
			total := uint8(len(chunks))
			var out [1500]byte
			for i, ch := range chunks {
				meta := [2]byte{fid, (uint8(i) << 4) | total}
				wl := wrapRTP(out[:], ch, media, now, false, i > 0, &meta, tx)
				if wl <= 0 {
					return errSRTPNotReady
				}
				if _, err := conn.WriteTo(out[:wl], addr); err != nil {
					return err
				}
			}
			return nil
		}
	}
	var out [2048]byte
	wl := wrapRTP(out[:], p, media, now, len(p) == 0, false, nil, tx)
	if wl <= 0 {
		return errSRTPNotReady
	}
	_, err := conn.WriteTo(out[:wl], addr)
	return err
}

func (s *ServerPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	sess, redirect := s.lookupWrite(addr.String(), time.Now().UnixNano())
	if sess == nil {
		if s.strict {
			return len(p), nil
		}
		return s.PacketConn.WriteTo(p, addr)
	}
	target := addr
	if redirect != nil {
		target = redirect
	}
	kp := sess.keys.Load()
	if kp == nil {
		if s.strict {
			return len(p), nil
		}
		return s.PacketConn.WriteTo(p, addr)
	}
	if err := writeWrapped(s.PacketConn, target, p, &sess.media, kp.tx); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (s *ServerPacketConn) Close() error {
	s.closeOnce.Do(func() { close(s.closeCh) })
	return s.PacketConn.Close()
}

// ClientPacketConn wraps a net.PacketConn with zero-dep STUN + DTLS 1.2 + SRTP framing.
type ClientPacketConn struct {
	net.PacketConn
	secret   string
	iceUser  string
	media    rtpState
	keys     atomic.Pointer[srtpKeyPair]
	peerAddr atomic.Value // net.Addr
	lastTxNs atomic.Int64

	hsMu         sync.Mutex
	hsDone       chan struct{}
	dtls         *dtlsLiteClient
	activeReader atomic.Int32
	stunRespCh   chan []byte
	dtlsRxCh     chan []byte
	kaOnce       sync.Once
	closeOnce    sync.Once
	closeCh      chan struct{}
}

// WrapClientPacketConnWithConfig returns a zero-dep RFC 7983 client wrapper around conn.
func WrapClientPacketConnWithConfig(conn net.PacketConn, cfg ClientConfig) *ClientPacketConn {
	var ub [8]byte
	_, _ = rand.Read(ub[:])
	c := &ClientPacketConn{
		PacketConn: conn,
		secret:     cfg.STUNSecret,
		iceUser:    hex.EncodeToString(ub[:4]) + ":" + hex.EncodeToString(ub[4:8]),
		stunRespCh: make(chan []byte, 8),
		dtlsRxCh:   make(chan []byte, 16),
		closeCh:    make(chan struct{}),
	}
	c.media.init()
	return c
}

func (c *ClientPacketConn) keepaliveLoop() {
	t := time.NewTicker(20 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-c.closeCh:
			return
		case <-t.C:
			kp := c.keys.Load()
			addr, _ := c.peerAddr.Load().(net.Addr)
			if kp == nil || addr == nil {
				continue
			}
			nowNs := time.Now().UnixNano()
			if nowNs-c.lastTxNs.Load() < int64(20*time.Millisecond) {
				continue
			}
			_ = writeWrapped(c.PacketConn, addr, nil, &c.media, kp.tx)
			c.lastTxNs.Store(nowNs)
		}
	}
}

func pushPacketNonBlocking(ch chan []byte, raw []byte) {
	cp := make([]byte, len(raw))
	copy(cp, raw)
	select {
	case ch <- cp:
	default:
	}
}

func (c *ClientPacketConn) recvHandshakePacket(wantSTUN bool, wait time.Duration, touchedDeadline *bool) ([]byte, bool, error) {
	ch := c.dtlsRxCh
	if wantSTUN {
		ch = c.stunRespCh
	}

	// Fast path: packet already demuxed by concurrent ReadFrom.
	select {
	case pkt := <-ch:
		return pkt, true, nil
	default:
	}

	// When quic-go (or another reader) is already inside ReadFrom, wait on the
	// demuxed channel instead of competing on PacketConn.ReadFrom or mutating
	// its read deadline.
	if c.activeReader.Load() > 0 {
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case pkt := <-ch:
			return pkt, true, nil
		case <-timer.C:
			return nil, false, nil
		case <-c.closeCh:
			return nil, false, net.ErrClosed
		}
	}

	*touchedDeadline = true
	_ = c.PacketConn.SetReadDeadline(time.Now().Add(wait))
	var buf [2048]byte
	n, _, err := c.PacketConn.ReadFrom(buf[:])
	if err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			return nil, false, nil
		}
		return nil, false, err
	}
	if n == 0 {
		return nil, false, nil
	}
	raw := buf[:n]
	if isSTUNPacket(raw) {
		if wantSTUN {
			cp := make([]byte, n)
			copy(cp, raw)
			return cp, true, nil
		}
		pushPacketNonBlocking(c.stunRespCh, raw)
		return nil, false, nil
	}
	if isDTLSRecord(raw) {
		if !wantSTUN {
			cp := make([]byte, n)
			copy(cp, raw)
			return cp, true, nil
		}
		pushPacketNonBlocking(c.dtlsRxCh, raw)
		return nil, false, nil
	}
	return nil, false, nil
}

func (c *ClientPacketConn) ensureConnected(addr net.Addr) error {
	if c.keys.Load() != nil {
		return nil
	}
	c.hsMu.Lock()
	if c.keys.Load() != nil {
		c.hsMu.Unlock()
		return nil
	}
	touchedDeadline := false
	defer func() {
		if touchedDeadline {
			_ = c.PacketConn.SetReadDeadline(time.Time{})
		}
	}()

	// Run STUN + DTLS 1.2 handshake with 300ms retry pacing.
	req, _ := buildSTUNBindingRequest(c.iceUser, c.secret, 2130706431, 0x123456789ABCDEF0)
	gotSTUN := false
	for attempt := 0; attempt < 6 && !gotSTUN; attempt++ {
		if _, err := c.PacketConn.WriteTo(req, addr); err != nil {
			c.hsMu.Unlock()
			return err
		}
		pkt, ok, err := c.recvHandshakePacket(true, 300*time.Millisecond, &touchedDeadline)
		if err != nil {
			c.hsMu.Unlock()
			return err
		}
		if ok && isSTUNPacket(pkt) {
			if m, perr := parseSTUN(pkt); perr == nil && m.msgType == stunTypeBindingResponse {
				gotSTUN = true
				break
			}
		}
	}

	// Browser-like 95..210ms jitter between STUN success and DTLS ClientHello.
	var jb [1]byte
	_, _ = rand.Read(jb[:])
	time.Sleep(time.Duration(95+int(jb[0])%116) * time.Millisecond)

	c.dtls = newDTLSLiteClient()
	ch := c.dtls.start()
	lastFlight := ch
	if _, err := c.PacketConn.WriteTo(ch, addr); err != nil {
		c.hsMu.Unlock()
		return err
	}

	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		pkt, ok, err := c.recvHandshakePacket(false, 300*time.Millisecond, &touchedDeadline)
		if err != nil {
			c.hsMu.Unlock()
			return err
		}
		if !ok {
			_, _ = c.PacketConn.WriteTo(lastFlight, addr)
			continue
		}
		if !isDTLSRecord(pkt) {
			continue
		}
		replies, herr := c.dtls.handle(pkt)
		if herr != nil {
			c.hsMu.Unlock()
			return herr
		}
		for _, r := range replies {
			lastFlight = r
			if _, err := c.PacketConn.WriteTo(r, addr); err != nil {
				c.hsMu.Unlock()
				return err
			}
		}
		if c.dtls.done && c.dtls.keys != nil {
			c.keys.Store(c.dtls.keys)
			c.peerAddr.Store(addr)
			c.lastTxNs.Store(time.Now().UnixNano())
			c.kaOnce.Do(func() { go c.keepaliveLoop() })
			c.hsMu.Unlock()
			return nil
		}
	}
	c.hsMu.Unlock()
	return errDTLSHandshake
}

func (c *ClientPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if err := c.ensureConnected(addr); err != nil {
		return 0, err
	}
	kp := c.keys.Load()
	if kp == nil {
		return 0, errSRTPNotReady
	}
	if err := writeWrapped(c.PacketConn, addr, p, &c.media, kp.tx); err != nil {
		return 0, err
	}
	c.peerAddr.Store(addr)
	c.lastTxNs.Store(time.Now().UnixNano())
	return len(p), nil
}

func (c *ClientPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.activeReader.Add(1)
	defer c.activeReader.Add(-1)

	var buf [2048]byte
	for {
		n, addr, err := c.PacketConn.ReadFrom(buf[:])
		if err != nil {
			return 0, addr, err
		}
		if n == 0 {
			continue
		}
		raw := buf[:n]
		if isSTUNPacket(raw) {
			pushPacketNonBlocking(c.stunRespCh, raw)
			continue
		}
		if isDTLSRecord(raw) {
			pushPacketNonBlocking(c.dtlsRxCh, raw)
			continue
		}
		if raw[0] >= 0x80 && raw[0] <= 0xBF {
			kp := c.keys.Load()
			if kp == nil {
				continue
			}
			pt := raw[1] & 0x7F
			if pt >= 72 && pt <= 78 || (raw[1] >= 200 && raw[1] <= 206) {
				continue
			}
			nDec, ok := unwrapRTP(p, raw, kp.rx, &c.media.fragReasm, time.Now().UnixNano())
			if !ok || nDec == 0 {
				continue
			}
			return nDec, addr, nil
		}
	}
}

func (c *ClientPacketConn) Close() error {
	c.closeOnce.Do(func() { close(c.closeCh) })
	return c.PacketConn.Close()
}
