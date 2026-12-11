package nakis

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

type session struct {
	tun  *Tunnel
	gate *Gate

	client bool
	target string
	fail   func(target string, err error)
	half   time.Duration
	drain  time.Duration

	greeted atomic.Bool
	wrote   atomic.Bool
	napSent atomic.Bool
	napSeen atomic.Bool
	broken  atomic.Bool
	clean   atomic.Bool

	emitErr atomic.Pointer[error]

	dead     chan struct{}
	closeOne sync.Once
	frames   chan []byte
	readDone chan struct{}
	readErr  error

	rMu     sync.Mutex
	dMu     sync.Mutex
	rDead   time.Time
	dl      chan struct{}
	cur     []byte
	curBase []byte

	wMu sync.Mutex
}

func newSession(tun *Tunnel, client bool, target string, first []byte, inner bool, cfg *SessionConfig) *session {
	s := &session{
		tun:      tun,
		client:   client,
		target:   target,
		half:     cfg.HalfCloseTimeout,
		drain:    cfg.DrainWindow,
		dead:     make(chan struct{}),
		frames:   make(chan []byte, 8),
		readDone: make(chan struct{}),
		dl:       make(chan struct{}),
	}
	plan, pad, fill := cfg.flight(client, inner, len(first))
	s.gate = NewGate(GateOptions{
		Pack:  cfg.SendPack,
		Tail:  cfg.SendTail,
		Quiet: cfg.SendQuiet,
		Head:  Headroom,
		Plan:  plan,
		Pad:   pad,
		Fill:  fill,
	}, s.emit)
	if len(first) > 0 {
		s.gate.Feed(first)
	}
	return s
}

func (c *session) start() {
	go c.readLoop()
}

func (c *session) emit(wire []byte, pad int) error {
	if c.client || c.greeted.Load() {
		err := c.tun.SendWirePad(wire, pad)
		if err != nil {
			c.broken.Store(true)
			c.emitErr.Store(&err)
		}
		return err
	}
	c.wMu.Lock()
	if c.greeted.Load() {
		c.wMu.Unlock()
		err := c.tun.SendWirePad(wire, pad)
		if err != nil {
			c.broken.Store(true)
			c.emitErr.Store(&err)
		}
		return err
	}
	c.greeted.Store(true)
	c.wMu.Unlock()

	n := len(wire) - Headroom
	out := GetBuf(Headroom + n + 1)
	copy(out[Headroom+1:], wire[Headroom:])
	out[Headroom] = RespCozy
	binary.BigEndian.PutUint16(out, uint16(n+1))
	err := c.tun.SendWirePad(out, pad)
	PutBuf(out)
	if err != nil {
		c.broken.Store(true)
		c.emitErr.Store(&err)
	}
	return err
}

func (c *session) readLoop() {
	defer close(c.readDone)
	defer close(c.frames)
	if c.client {
		if err := c.tun.ReadReply(); err != nil {
			c.broken.Store(true)
			c.readErr = err
			if c.fail != nil {
				c.fail(c.target, err)
			}
			return
		}
	}
	for {
		if c.napSent.Load() {
			_ = c.tun.SetReadDeadline(time.Now().Add(c.half))
		}
		p, err := c.tun.ReadFrame()
		if err != nil {
			if errors.Is(err, ErrNap) {
				c.napSeen.Store(true)
				if !c.tun.Dirty() {
					c.clean.Store(true)
				}
				_ = c.tun.SetReadDeadline(time.Time{})
			} else {
				c.broken.Store(true)
				c.readErr = err
			}
			return
		}
		select {
		case c.frames <- p:
		case <-c.dead:
			PutBuf(p)
			return
		}
	}
}

func (c *session) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.rMu.Lock()
	defer c.rMu.Unlock()
	for len(c.cur) == 0 {
		c.dMu.Lock()
		dead, dl := c.rDead, c.dl
		c.dMu.Unlock()
		var timer *time.Timer
		var timerC <-chan time.Time
		if !dead.IsZero() {
			d := time.Until(dead)
			if d <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(d)
			timerC = timer.C
		}
		select {
		case fr, ok := <-c.frames:
			if timer != nil {
				timer.Stop()
			}
			if !ok {
				if c.broken.Load() && c.readErr != nil {
					return 0, c.readErr
				}
				return 0, io.EOF
			}
			c.curBase, c.cur = fr, fr
		case <-timerC:
			return 0, os.ErrDeadlineExceeded
		case <-dl:
			if timer != nil {
				timer.Stop()
			}
		}
	}
	n := copy(p, c.cur)
	c.cur = c.cur[n:]
	if len(c.cur) == 0 {
		PutBuf(c.curBase)
		c.curBase, c.cur = nil, nil
	}
	return n, nil
}

func (c *session) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if c.broken.Load() {
		if e := c.emitErr.Load(); e != nil {
			return 0, *e
		}
		return 0, net.ErrClosed
	}
	c.wrote.Store(true)
	c.gate.Feed(p)
	return len(p), nil
}

func (c *session) CloseWrite() error {
	c.shut()
	return nil
}

func (c *session) shut() {
	if !c.napSent.CompareAndSwap(false, true) {
		return
	}
	if c.broken.Load() {
		return
	}
	c.gate.Flush()
	c.gate.Close()
	c.wMu.Lock()
	defer c.wMu.Unlock()
	if !c.client && !c.greeted.Load() {
		c.greeted.Store(true)
		if !c.wrote.Load() && !c.napSeen.Load() {
			_ = c.tun.Send(nil, OopsBytes(0, "connect failed"))
			c.broken.Store(true)
			return
		}
		if err := c.tun.Send(nil, CozyByte); err != nil {
			c.broken.Store(true)
		}
	}
	if c.broken.Load() {
		return
	}
	if err := c.tun.Nap(); err != nil {
		c.broken.Store(true)
	}
}

func (c *session) waitPeer() {
	select {
	case <-c.readDone:
		return
	default:
	}
	if c.drain <= 0 || c.broken.Load() {
		return
	}
	_ = c.tun.SetReadDeadline(time.Now().Add(c.drain))
	t := time.NewTimer(c.drain + 100*time.Millisecond)
	defer t.Stop()
	select {
	case <-c.readDone:
	case <-t.C:
		c.broken.Store(true)
	}
	_ = c.tun.SetReadDeadline(time.Time{})
}

func (c *session) Close() error {
	c.shut()
	c.waitPeer()
	c.closeOne.Do(func() { close(c.dead) })
	return nil
}

func (c *session) Reusable() bool {
	if c.broken.Load() || !c.napSent.Load() || !c.napSeen.Load() || !c.clean.Load() {
		return false
	}
	if c.emitErr.Load() != nil {
		return false
	}
	return true
}

func (c *session) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return nil
}

func (c *session) SetReadDeadline(t time.Time) error {
	c.dMu.Lock()
	c.rDead = t
	close(c.dl)
	c.dl = make(chan struct{})
	c.dMu.Unlock()
	return nil
}

func (c *session) SetWriteDeadline(time.Time) error { return nil }

func (c *session) LocalAddr() net.Addr  { return c.tun.LocalAddr() }
func (c *session) RemoteAddr() net.Addr { return c.tun.RemoteAddr() }

const (
	udpQueueMax = 1 << 20
	udpBatchMax = 32 << 10
	udpPadMax   = 400
)

type udpAddr struct {
	host string
	port uint16
}

func (a udpAddr) appendTo(b []byte) ([]byte, error) {
	if ip := net.ParseIP(a.host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			b = append(b, 1)
			b = append(b, v4...)
		} else {
			b = append(b, 4)
			b = append(b, ip.To16()...)
		}
	} else {
		if len(a.host) == 0 || len(a.host) > 255 {
			return nil, errMangled
		}
		b = append(b, 3, byte(len(a.host)))
		b = append(b, a.host...)
	}
	return binary.BigEndian.AppendUint16(b, a.port), nil
}

func readUDAddr(r io.Reader, atyp byte) (udpAddr, error) {
	var a udpAddr
	switch atyp {
	case 1, 4:
		raw := make([]byte, 4)
		if atyp == 4 {
			raw = make([]byte, 16)
		}
		if _, err := io.ReadFull(r, raw); err != nil {
			return a, err
		}
		a.host = net.IP(raw).String()
	case 3:
		var n [1]byte
		if _, err := io.ReadFull(r, n[:]); err != nil {
			return a, err
		}
		if n[0] == 0 {
			return a, errMangled
		}
		name := make([]byte, n[0])
		if _, err := io.ReadFull(r, name); err != nil {
			return a, err
		}
		a.host = string(name)
	default:
		return a, errMangled
	}
	var pb [2]byte
	if _, err := io.ReadFull(r, pb[:]); err != nil {
		return a, err
	}
	a.port = binary.BigEndian.Uint16(pb[:])
	return a, nil
}

var errMangled = errors.New("nakis: malformed udp record")

func appendRecord(b []byte, a udpAddr, data []byte) ([]byte, error) {
	if len(data) > 0xFFFF {
		return nil, errMangled
	}
	b, err := a.appendTo(b)
	if err != nil {
		return nil, err
	}
	b = binary.BigEndian.AppendUint16(b, uint16(len(data)))
	return append(b, data...), nil
}

func udpAddrOf(addr net.Addr) (udpAddr, error) {
	switch a := addr.(type) {
	case *net.UDPAddr:
		return udpAddr{host: a.IP.String(), port: uint16(a.Port)}, nil
	case *net.TCPAddr:
		return udpAddr{host: a.IP.String(), port: uint16(a.Port)}, nil
	}
	host, port, err := net.SplitHostPort(addr.String())
	if err != nil {
		return udpAddr{}, err
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return udpAddr{}, err
	}
	return udpAddr{host: host, port: uint16(p)}, nil
}

