//go:build !no_tsubasa

// Package tsubasa implements the client side of the Tsubasa v2 UDP stream transport.
// Wire reference: https://github.com/AFK-in-RL/tsubasa/blob/v1.310.34/PROTOCOL.md
package tsubasa

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"sync"
	"time"
)

type Config struct {
	Password   string
	Paths, MTU int
	FEC, Obfs  bool
	ObfsPrefix string

	once sync.Once
	psk  []byte
}

// 每次 Argon2 派生需要 64 MiB，避免并行健康检查同时为整份订阅分配内存。
var deriving = make(chan struct{}, 1)

func (cfg *Config) Dial(ctx context.Context, dial func(context.Context) (net.Conn, error)) (*Client, error) {
	if cfg.Paths < 1 || cfg.Paths > 16 || cfg.MTU < 1200 || cfg.MTU > 65507 || cfg.Password == "" {
		return nil, errors.New("tsubasa: invalid client configuration")
	}
	select {
	case deriving <- struct{}{}:
		cfg.once.Do(func() { cfg.psk = derivePSK(cfg.Password) })
		<-deriving
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	var token [4]byte
	if _, err := rand.Read(token[:]); err != nil {
		return nil, err
	}
	paths := make([]net.Conn, 0, cfg.Paths)
	defer func() {
		for _, conn := range paths {
			conn.Close()
		}
	}()
	for len(paths) < cfg.Paths {
		conn, err := dial(ctx)
		if err != nil {
			return nil, err
		}
		paths = append(paths, conn)
		// 多条流共用一个套接字，尽量为突发流量留出接收空间。
		if udp, ok := conn.(interface{ SetReadBuffer(int) error }); ok {
			for size := 4 << 20; size >= 256<<10; size /= 2 {
				if udp.SetReadBuffer(size) == nil {
					break
				}
			}
		}
	}
	keys, err := handshake(ctx, paths[0], cfg.psk, cfg.Obfs, cfg.ObfsPrefix)
	if err != nil {
		return nil, err
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	// 会话头 12 字节、AEAD 标签 16 字节、STREAM 头 7 字节。
	c := &Client{
		paths: paths, keys: keys, token: binary.BigEndian.Uint32(token[:]),
		budget: cfg.MTU - 28 - 7, fec: cfg.FEC,
		done: make(chan struct{}), wake: make(chan struct{}), out: make(chan outgoing, 1024),
		flows: make(map[uint64]*stream), initialMax: streamWindow, connMax: connWindow,
		lastRecv: time.Now(),
	}
	if cfg.Obfs {
		c.budget -= 17
	}
	paths = nil // 成功后由 Client 负责关闭每条路径。
	c.sender.init()
	for i := range c.paths {
		c.queue(byte(i), []byte{0x43})
	}
	go c.writeLoop()
	go c.maintenance()
	for _, conn := range c.paths {
		go c.readLoop(conn)
	}
	return c, nil
}

type outgoing struct {
	path  byte
	frame []byte
}

type Client struct {
	paths  []net.Conn
	keys   *sessionKeys
	token  uint32
	budget int
	fec    bool
	done   chan struct{}
	out    chan outgoing

	// 逻辑流、窗口和收发包号共享这把锁。读写套接字时不持锁。
	mu      sync.Mutex
	err     error
	wake    chan struct{}
	waiters int

	flows                          map[uint64]*stream
	retired                        map[uint64]retiredStream
	lastID                         uint64
	initialMax, connMax, sent      uint64
	consumed, buffered, lastCredit uint64
	connLimitSet                   bool

	sender        sender
	receiver      receiver
	pendingAck    int
	lastRecv      time.Time
	stats         [16]pathStats
	reportEvery   time.Duration
	reportVersion uint16
}

func (c *Client) Closed() bool {
	select {
	case <-c.done:
		return true
	default:
		return false
	}
}

func (c *Client) Close() { c.shutdown(net.ErrClosed) }

func (c *Client) shutdown(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.fail(err)
}

func (c *Client) fail(err error) {
	if c.err != nil {
		return
	}
	c.err = err
	close(c.done)
	c.notify()
	for _, conn := range c.paths {
		conn.Close()
	}
}

func (c *Client) notify() {
	if c.waiters > 0 {
		close(c.wake)
		c.wake = make(chan struct{})
	}
}

func (c *Client) wait(timeout <-chan struct{}) error {
	wake := c.wake
	c.waiters++
	c.mu.Unlock()
	var err error
	select {
	case <-wake:
	case <-timeout:
		err = os.ErrDeadlineExceeded
	case <-c.done:
	}
	c.mu.Lock()
	c.waiters--
	if c.err != nil {
		return c.err
	}
	return err
}

func (c *Client) queue(path byte, frame []byte) error {
	if c.err != nil {
		return c.err
	}
	select {
	case c.out <- outgoing{path, frame}:
	default:
		// 数据写入有背压。控制报文突发时按 UDP 丢包处理，可靠帧由发送端补发。
	}
	return c.err
}

func (c *Client) blocked() bool {
	return c.sender.full() || len(c.out) >= cap(c.out)*3/4
}

func (c *Client) emit(own []byte) error {
	if len(own) == 0 || len(own) > c.budget {
		return errors.New("tsubasa: stream packet too large")
	}
	frame := make([]byte, 7+len(own))
	frame[0] = 0x0f
	binary.BigEndian.PutUint16(frame[1:], uint16(len(own)))
	binary.BigEndian.PutUint32(frame[3:], c.token)
	copy(frame[7:], own)
	// 流 ACK 同时带上到达进度，供服务端及时更新各条路径的拥塞窗口和发送速率。
	if own[0] == 0 && c.reportEvery > 0 {
		now := time.Now()
		sent := false
		for i := range c.paths {
			if !c.stats[i].dirty {
				continue
			}
			if !sent {
				c.queue(byte(i), c.appendReport(frame, byte(i), now))
				sent = true
			} else {
				c.tryReport(byte(i), now, true)
			}
		}
		if sent {
			return c.err
		}
	}
	return c.queue(c.sender.path(len(c.paths)), frame)
}

func (c *Client) writeLoop() {
	for {
		select {
		case <-c.done:
			return
		case p := <-c.out:
			if len(c.out) == cap(c.out)*3/4-1 {
				c.mu.Lock()
				c.notify()
				c.mu.Unlock()
			}
			packet, err := c.keys.seal(p.path, p.frame)
			if err == nil {
				_, err = c.paths[p.path].Write(packet)
			}
			if err != nil {
				c.shutdown(err)
				return
			}
		}
	}
}

func (c *Client) readLoop(conn net.Conn) {
	buf := make([]byte, 65535)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			c.shutdown(err)
			return
		}
		path, counter, frame, err := c.keys.open(buf[:n])
		if err != nil || int(path) >= len(c.paths) {
			continue
		}
		c.mu.Lock()
		if c.err == nil {
			c.handle(path, counter, frame, time.Now())
		}
		c.mu.Unlock()
	}
}

func (c *Client) maintenance() {
	t := time.NewTicker(10 * time.Millisecond)
	defer t.Stop()
	lastPing := time.Now()
	for {
		select {
		case <-c.done:
			return
		case now := <-t.C:
			c.mu.Lock()
			if c.err == nil {
				if now.Sub(c.lastRecv) > 50*time.Second || !c.retry(now) {
					c.fail(os.ErrDeadlineExceeded)
				} else {
					if c.pendingAck > 0 {
						c.sendAck()
					}
					for i := range c.paths {
						c.tryReport(byte(i), now, false)
					}
					if now.Sub(lastPing) >= 15*time.Second {
						for i := range c.paths {
							c.queue(byte(i), []byte{0x43})
						}
						c.send(streamFrame{kind: framePing})
						lastPing = now
					}
				}
			}
			c.mu.Unlock()
		}
	}
}

func (c *Client) sendAck() {
	report := appendStreamFrame(nil, streamFrame{kind: frameTally, tally: c.receiver.report()})
	c.emit(append(binary.AppendUvarint([]byte{0}, uint64(len(report))), report...))
	c.pendingAck = 0
}

func (c *Client) handle(path byte, counter uint64, frame []byte, now time.Time) {
	c.lastRecv = now
	st := &c.stats[path]
	if st.packets == 0 || counter > st.highest {
		st.highest, st.arrived = counter, now
	}
	st.packets++
	st.bytes += uint64(len(frame) + 28)
	kind := frame[0] & 0x3f
	if frame[0]&0x80 != 0 {
		end := len(frame) - 2
		if end < 1 {
			return
		}
		start := end - int(binary.BigEndian.Uint16(frame[end:]))
		if start < 1 {
			return
		}
		c.fields(path, frame[start:end])
		frame = frame[:start]
	}
	if kind != 0 {
		st.dirty = true
	}
	c.tryReport(path, now, frame[0]&0x40 != 0)
	if kind != 0x0f || len(frame) < 7 || binary.BigEndian.Uint32(frame[3:]) != c.token {
		return
	}
	n := int(binary.BigEndian.Uint16(frame[1:]))
	if n > len(frame)-7 {
		return
	}
	// 分离接收缓冲区，乱序帧和待修复的条带可能跨越多次读取。
	pn, back, frames, own, err := parseStreamPacket(append([]byte(nil), frame[7:7+n]...))
	if err != nil {
		return
	}
	for len(frames) > 0 {
		switch frames[0].kind {
		case frameGone:
			c.fail(net.ErrClosed)
			return
		case frameTally:
			if c.sender.ack(frames[0].tally, now) {
				c.notify()
			}
			frames = frames[1:]
			continue
		}
		break
	}
	if pn == 0 {
		return
	}
	if err := c.receiver.accept(pn, back, frames, own, c.deliver); err != nil {
		c.fail(err)
		return
	}
	c.pendingAck++
	if c.pendingAck >= 2 {
		c.sendAck()
	}
}

type pathStats struct {
	highest, packets, bytes uint64
	arrived, reported       time.Time
	dirty                   bool
}

// §5.2 仅回执服务端声明，不对对端改变路径、端口或地址的建议做本地配置变更。
func (c *Client) fields(path byte, b []byte) {
	var seen []byte
	for len(b) >= 2 {
		tag, n := b[0], int(b[1])
		b = b[2:]
		if n > len(b) {
			return
		}
		v := b[:n]
		b = b[n:]
		if tag < 0x10 || tag > 0x17 || n < 2 {
			continue
		}
		version := binary.BigEndian.Uint16(v)
		if tag == 0x17 && n == 6 && int16(version-c.reportVersion) > 0 {
			c.reportVersion = version
			c.reportEvery = time.Duration(binary.BigEndian.Uint32(v[2:])) * time.Microsecond
		}
		if len(seen) < 255 {
			seen = append(seen, tag, v[0], v[1])
		}
	}
	if len(seen) > 0 {
		reply := append([]byte{0x80, 2, byte(len(seen))}, seen...)
		c.queue(path, binary.BigEndian.AppendUint16(reply, uint16(len(seen)+2)))
	}
}

func (c *Client) tryReport(path byte, now time.Time, force bool) {
	s := &c.stats[path]
	if !force && (!s.dirty || c.reportEvery == 0 || now.Sub(s.reported) < c.reportEvery) {
		return
	}
	c.queue(path, c.appendReport([]byte{0}, path, now))
}

func (c *Client) appendReport(b []byte, path byte, now time.Time) []byte {
	s := &c.stats[path]
	b[0] |= 0x80
	b = append(b, 1, 37, path)
	for _, v := range []uint64{s.highest, s.packets, s.bytes, uint64(s.arrived.UnixMicro())} {
		b = binary.BigEndian.AppendUint64(b, v)
	}
	held := now.Sub(s.arrived).Microseconds()
	if held < 0 {
		held = 0
	}
	b = binary.BigEndian.AppendUint32(b, uint32(held))
	s.dirty, s.reported = false, now
	return binary.BigEndian.AppendUint16(b, 39)
}
