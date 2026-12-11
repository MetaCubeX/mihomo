package ws

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

const maxMessage = 16 << 20

var (
	ErrBadFrame = errors.New("websocket: bad frame")
	ErrTooBig   = errors.New("websocket: message too large")
)

type Conn struct {
	conn   net.Conn
	br     *bufio.Reader
	bw     *bufio.Writer
	client bool

	wmu sync.Mutex

	frag       []byte
	fragOpcode byte
	pending    []byte
	closeOnce  sync.Once
}

func Dial(conn net.Conn, host, path string) (*Conn, error) {
	if path == "" {
		path = "/"
	}
	if host == "" {
		host = conn.RemoteAddr().String()
	}
	keyBytes := make([]byte, 16)
	if _, err := rand.Read(keyBytes); err != nil {
		return nil, err
	}
	key := base64.StdEncoding.EncodeToString(keyBytes)
	req := "GET " + path + " HTTP/1.1\r\n" +
		"Host: " + host + "\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: " + key + "\r\n" +
		"Sec-WebSocket-Version: 13\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		return nil, err
	}
	br := bufio.NewReaderSize(conn, 16<<10)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		return nil, fmt.Errorf("websocket: unexpected status %s", resp.Status)
	}
	if !strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") || !containsToken(resp.Header.Get("Connection"), "upgrade") {
		return nil, errors.New("websocket: bad upgrade response")
	}
	h := sha1.New()
	h.Write([]byte(key))
	h.Write([]byte(guid))
	if resp.Header.Get("Sec-WebSocket-Accept") != base64.StdEncoding.EncodeToString(h.Sum(nil)) {
		return nil, errors.New("websocket: bad accept")
	}
	return &Conn{conn: conn, br: br, bw: bufio.NewWriterSize(conn, 16<<10), client: true}, nil
}

func Accept(conn net.Conn, br *bufio.Reader, path string) (*Conn, error) {
	if path == "" {
		path = "/"
	}
	req, err := http.ReadRequest(br)
	if err != nil {
		return nil, err
	}
	bad := func(code int) (*Conn, error) {
		_, _ = io.WriteString(conn, fmt.Sprintf("HTTP/1.1 %d %s\r\nConnection: close\r\nContent-Length: 0\r\n\r\n", code, http.StatusText(code)))
		return nil, fmt.Errorf("websocket: request refused with %d", code)
	}
	if req.Method != http.MethodGet {
		return bad(http.StatusMethodNotAllowed)
	}
	if req.URL.Path != path {
		return bad(http.StatusNotFound)
	}
	if !strings.EqualFold(req.Header.Get("Upgrade"), "websocket") || !containsToken(req.Header.Get("Connection"), "upgrade") {
		return bad(http.StatusBadRequest)
	}
	if req.Header.Get("Sec-WebSocket-Version") != "13" {
		return bad(http.StatusUpgradeRequired)
	}
	key := req.Header.Get("Sec-WebSocket-Key")
	decoded, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(decoded) != 16 {
		return bad(http.StatusBadRequest)
	}
	h := sha1.New()
	h.Write([]byte(key))
	h.Write([]byte(guid))
	accept := base64.StdEncoding.EncodeToString(h.Sum(nil))
	bw := bufio.NewWriterSize(conn, 16<<10)
	if _, err := bw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n"); err != nil {
		return nil, err
	}
	if err := bw.Flush(); err != nil {
		return nil, err
	}
	return &Conn{conn: conn, br: br, bw: bw}, nil
}

func containsToken(header, token string) bool {
	for _, part := range strings.Split(header, ",") {
		if strings.EqualFold(strings.TrimSpace(part), token) {
			return true
		}
	}
	return false
}

func (c *Conn) writeFrame(fin bool, opcode byte, payload []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	return c.writeFrameLocked(fin, opcode, payload)
}

func (c *Conn) writeFrameLocked(fin bool, opcode byte, payload []byte) error {
	header := make([]byte, 2, 14)
	if fin {
		header[0] = 0x80
	}
	header[0] |= opcode
	n := len(payload)
	switch {
	case n < 126:
		header[1] = byte(n)
	case n <= 65535:
		header[1] = 126
		header = append(header, byte(n>>8), byte(n))
	default:
		header[1] = 127
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		header = append(header, ext[:]...)
	}
	if c.client {
		header[1] |= 0x80
		var mask [4]byte
		if _, err := rand.Read(mask[:]); err != nil {
			return err
		}
		header = append(header, mask[:]...)
		masked := make([]byte, n)
		for i := range payload {
			masked[i] = payload[i] ^ mask[i&3]
		}
		payload = masked
	}
	if _, err := c.bw.Write(header); err != nil {
		return err
	}
	if _, err := c.bw.Write(payload); err != nil {
		return err
	}
	return c.bw.Flush()
}

func (c *Conn) readFrame() (bool, byte, []byte, error) {
	header := make([]byte, 2)
	if _, err := io.ReadFull(c.br, header); err != nil {
		return false, 0, nil, err
	}
	fin := header[0]&0x80 != 0
	if header[0]&0x70 != 0 {
		return false, 0, nil, ErrBadFrame
	}
	opcode := header[0] & 0x0f
	masked := header[1]&0x80 != 0
	if c.client == masked {
		return false, 0, nil, ErrBadFrame
	}
	length := uint64(header[1] & 0x7f)
	if opcode >= 0x8 {
		if opcode > 0xa || !fin || length > 125 {
			return false, 0, nil, ErrBadFrame
		}
	} else if opcode > 0x2 {
		return false, 0, nil, ErrBadFrame
	}
	if length == 126 {
		var ext [2]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
		if length < 126 {
			return false, 0, nil, ErrBadFrame
		}
	} else if length == 127 {
		var ext [8]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		length = binary.BigEndian.Uint64(ext[:])
		if length < 65536 || length>>63 != 0 {
			return false, 0, nil, ErrBadFrame
		}
	}
	if length > maxMessage {
		return false, 0, nil, ErrTooBig
	}
	var mask [4]byte
	if masked {
		if _, err := io.ReadFull(c.br, mask[:]); err != nil {
			return false, 0, nil, err
		}
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(c.br, payload); err != nil {
		return false, 0, nil, err
	}
	if masked {
		for i := range payload {
			payload[i] ^= mask[i&3]
		}
	}
	return fin, opcode, payload, nil
}

func (c *Conn) readMessage() ([]byte, error) {
	for {
		fin, opcode, payload, err := c.readFrame()
		if err != nil {
			return nil, err
		}
		switch opcode {
		case 0x0:
			if c.fragOpcode == 0 {
				return nil, ErrBadFrame
			}
			if len(c.frag)+len(payload) > maxMessage {
				return nil, ErrTooBig
			}
			c.frag = append(c.frag, payload...)
			if fin {
				data := c.frag
				c.frag, c.fragOpcode = nil, 0
				return data, nil
			}
		case 0x1, 0x2:
			if c.fragOpcode != 0 {
				return nil, ErrBadFrame
			}
			if opcode == 0x1 {
				return nil, ErrBadFrame
			}
			if fin {
				return payload, nil
			}
			c.fragOpcode = opcode
			c.frag = payload
		case 0x8:
			if len(payload) == 1 {
				return nil, ErrBadFrame
			}
			_ = c.writeFrame(true, 0x8, payload)
			return nil, io.EOF
		case 0x9:
			if err := c.writeFrame(true, 0xa, payload); err != nil {
				return nil, err
			}
		case 0xa:
		}
	}
}

func (c *Conn) Read(p []byte) (int, error) {
	for len(c.pending) == 0 {
		data, err := c.readMessage()
		if err != nil {
			return 0, err
		}
		c.pending = data
	}
	n := copy(p, c.pending)
	c.pending = c.pending[n:]
	return n, nil
}

func (c *Conn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if err := c.writeFrame(true, 0x2, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *Conn) Close() error {
	c.closeOnce.Do(func() {
		_ = c.writeFrame(true, 0x8, []byte{0x03, 0xe8})
	})
	return c.conn.Close()
}

func (c *Conn) LocalAddr() net.Addr  { return c.conn.LocalAddr() }
func (c *Conn) RemoteAddr() net.Addr { return c.conn.RemoteAddr() }

func (c *Conn) SetDeadline(t time.Time) error {
	if err := c.conn.SetReadDeadline(t); err != nil {
		return err
	}
	return c.conn.SetWriteDeadline(t)
}

func (c *Conn) SetReadDeadline(t time.Time) error  { return c.conn.SetReadDeadline(t) }
func (c *Conn) SetWriteDeadline(t time.Time) error { return c.conn.SetWriteDeadline(t) }

var _ net.Conn = (*Conn)(nil)
