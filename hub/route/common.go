package route

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	N "github.com/metacubex/mihomo/common/net"

	"github.com/metacubex/chi"
	"github.com/metacubex/http"
)

const (
	wsOpText   = 0x1
	wsOpBinary = 0x2
	wsOpClose  = 0x8
	wsOpPing   = 0x9
	wsOpPong   = 0xa
)

type wsConn struct {
	conn      net.Conn
	writeMux  sync.Mutex
	done      chan struct{}
	closeOnce sync.Once
}

func (c *wsConn) Done() <-chan struct{} {
	return c.done
}

func (c *wsConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		close(c.done)
		err = c.conn.Close()
	})
	return err
}

func (c *wsConn) WriteMessage(op byte, p []byte) error {
	c.writeMux.Lock()
	defer c.writeMux.Unlock()
	return wsWriteServerMessage(c.conn, op, p)
}

func (c *wsConn) WriteText(p []byte) error {
	return c.WriteMessage(wsOpText, p)
}

func (c *wsConn) readPump(r *bufio.Reader) {
	defer c.Close()

	var hdr [2]byte
	var maskKey [4]byte
	var extLen [8]byte
	var ctrlBuf [125]byte

	for {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return
		}

		fin := hdr[0]&0x80 != 0
		rsv := hdr[0] & 0x70
		op := hdr[0] & 0x0f
		masked := hdr[1]&0x80 != 0
		payloadLen := uint64(hdr[1] & 0x7f)

		// RFC 6455 §5.1 & §5.2: client frames must be masked, and RSV bits must be 0.
		if !masked || rsv != 0 {
			return
		}

		switch payloadLen {
		case 126:
			if _, err := io.ReadFull(r, extLen[:2]); err != nil {
				return
			}
			payloadLen = uint64(binary.BigEndian.Uint16(extLen[:2]))
		case 127:
			if _, err := io.ReadFull(r, extLen[:8]); err != nil {
				return
			}
			payloadLen = binary.BigEndian.Uint64(extLen[:8])
			if payloadLen&(1<<63) != 0 {
				return
			}
		}

		if _, err := io.ReadFull(r, maskKey[:]); err != nil {
			return
		}

		if op >= 0x8 {
			// RFC 6455 §5.5: control frames must not be fragmented and payload <= 125 bytes.
			if !fin || payloadLen > 125 {
				return
			}
			payload := ctrlBuf[:payloadLen]
			if _, err := io.ReadFull(r, payload); err != nil {
				return
			}
			for i := range payload {
				payload[i] ^= maskKey[i%4]
			}
			switch op {
			case wsOpPing:
				if err := c.WriteMessage(wsOpPong, payload); err != nil {
					return
				}
			case wsOpPong:
				// Ignore unsolicited pong frames.
			case wsOpClose:
				var closePayload []byte
				if len(payload) >= 2 {
					closePayload = payload[:2]
				}
				_ = c.WriteMessage(wsOpClose, closePayload)
				return
			default:
				return
			}
			continue
		}

		if payloadLen > 0 {
			if _, err := io.CopyN(io.Discard, r, int64(payloadLen)); err != nil {
				return
			}
		}
	}
}

// When name is composed of a partial escape string, Golang does not unescape it
func getEscapeParam(r *http.Request, paramName string) string {
	param := chi.URLParam(r, paramName)
	if newParam, err := url.PathUnescape(param); err == nil {
		param = newParam
	}
	return param
}

// wsUpgrade upgrades http connection to the websocket connection
// and starts a read pump to handle client control frames (Ping/Pong/Close).
func wsUpgrade(r *http.Request, w http.ResponseWriter) (*wsConn, error) {
	// See https://tools.ietf.org/html/rfc6455#section-4.1
	// The method of the request MUST be GET, and the HTTP version MUST be at least 1.1.
	var nonce string
	if r.Method != http.MethodGet {
		err := errors.New("handshake error: bad HTTP request method")
		body := err.Error()
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusMethodNotAllowed)
		w.Write([]byte(body))
		return nil, err
	} else if r.ProtoMajor < 1 || (r.ProtoMajor == 1 && r.ProtoMinor < 1) {
		err := errors.New("handshake error: bad HTTP protocol version")
		body := err.Error()
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusHTTPVersionNotSupported)
		w.Write([]byte(body))
		return nil, err
	} else if r.Host == "" {
		err := errors.New("handshake error: bad Host header")
		body := err.Error()
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte(body))
		return nil, err
	} else if u := r.Header.Get("Upgrade"); u != "websocket" && !strings.EqualFold(u, "websocket") {
		err := errors.New("handshake error: bad Upgrade header")
		body := err.Error()
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte(body))
		return nil, err
	} else if c := r.Header.Get("Connection"); c != "Upgrade" && !strings.Contains(strings.ToLower(c), "upgrade") {
		err := errors.New("handshake error: bad Connection header")
		body := err.Error()
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte(body))
		return nil, err
	} else if nonce = r.Header.Get("Sec-WebSocket-Key"); len(nonce) != 24 {
		err := errors.New("handshake error: bad Sec-WebSocket-Key header")
		body := err.Error()
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte(body))
		return nil, err
	} else if v := r.Header.Get("Sec-WebSocket-Version"); v != "13" {
		err := errors.New("handshake error: bad Sec-WebSocket-Version header")
		body := err.Error()
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		if v != "" {
			// According to RFC6455:
			// If this version does not match a version understood by the server, the
			// server MUST abort the WebSocket handshake described in this section and
			// instead send an appropriate HTTP error code (such as 426 Upgrade Required)
			// and a |Sec-WebSocket-Version| header field indicating the version(s) the
			// server is capable of understanding.
			w.Header().Set("Sec-WebSocket-Version", "13")
			w.WriteHeader(http.StatusUpgradeRequired)
		} else {
			w.WriteHeader(http.StatusBadRequest)
		}
		w.Write([]byte(body))
		return nil, err
	}

	conn, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		body := err.Error()
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte(body))
		return nil, err
	}

	// Clear deadlines set by server.
	conn.SetDeadline(time.Time{})

	rw.Writer.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
	header := http.Header{}
	header.Set("Upgrade", "websocket")
	header.Set("Connection", "Upgrade")
	header.Set("Sec-WebSocket-Accept", N.GetWebSocketSecAccept(nonce))
	header.Write(rw.Writer)
	rw.Writer.WriteString("\r\n")
	if err = rw.Writer.Flush(); err != nil {
		_ = conn.Close()
		return nil, err
	}

	wc := &wsConn{
		conn: conn,
		done: make(chan struct{}),
	}
	go wc.readPump(rw.Reader)
	return wc, nil
}

// wsWriteServerMessage writes message to w, considering that caller represents server side.
func wsWriteServerMessage(w io.Writer, op byte, p []byte) error {
	dataLen := len(p)

	// Make slice of bytes with capacity 14 that could hold any header.
	bts := make([]byte, 14)

	bts[0] |= 0x80   //FIN
	bts[0] |= 0 << 4 //RSV
	bts[0] |= op     //OPCODE

	var n int
	switch {
	case dataLen < 126:
		bts[1] = byte(dataLen)
		n = 2
	case dataLen < 65536:
		bts[1] = 126
		binary.BigEndian.PutUint16(bts[2:4], uint16(dataLen))
		n = 4
	default:
		bts[1] = 127
		binary.BigEndian.PutUint64(bts[2:10], uint64(dataLen))
		n = 10
	}

	_, err := w.Write(bts[:n])
	if err != nil {
		return err
	}
	_, err = w.Write(p)
	return err
}

// wsWriteServerText is the same as wsWriteServerMessage with ws.OpText.
func wsWriteServerText(w io.Writer, p []byte) error {
	const opText = 0x1
	return wsWriteServerMessage(w, opText, p)
}

// wsWriteServerBinary is the same as wsWriteServerMessage with ws.OpBinary.
func wsWriteServerBinary(w io.Writer, p []byte) error {
	const opBinary = 0x2
	return wsWriteServerMessage(w, opBinary, p)
}
