package naive

import (
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync"

	"github.com/metacubex/mihomo/common/pool"

	"github.com/metacubex/http"
	"github.com/metacubex/randv2"
)

const (
	paddedFrames = 8
	frameSize    = 64 << 10
)

// NaiveProxy's HttpProxyServerSocket selects the first supported type.
// Legacy clients signal variant 1 with the Padding header alone.
func negotiatePadding(request, response http.Header) (padded, ok bool) {
	if types := request.Values("Padding-Type-Request"); len(types) > 0 {
		first, _, _ := strings.Cut(types[0], ",")
		switch strings.TrimSpace(first) {
		case "1":
			padded = true
			response.Set("Padding-Type-Reply", "1")
		case "0":
			response.Set("Padding-Type-Reply", "0")
		default:
			return false, false
		}
	} else {
		padded = len(request.Values("Padding")) > 0
	}
	if padded {
		response.Set("Padding", paddingHeader())
	}
	return padded, true
}

func paddingHeader() string {
	// The first 16 symbols carry 64 random bits. HPACK Huffman coding
	// cannot shorten the value, including the trailing tildes.
	const symbols = "!#$()+<>?@[]^`{}"
	var b [62]byte
	bits := randv2.Uint64()
	for i := 0; i < 16; i++ {
		b[i] = symbols[bits&15]
		bits >>= 4
	}
	n := 30 + randv2.IntN(33)
	for i := 16; i < n; i++ {
		b[i] = '~'
	}
	return string(b[:n])
}

// Each direction switches independently to a raw byte stream after eight
// frames. A frame has a big-endian uint16 payload length, a uint8 padding
// length, the payload and the padding bytes.
type paddingConn struct {
	net.Conn
	readMu     sync.Mutex
	readFrames int
	header     [3]byte
	headerLen  int
	payload    int
	skip       int

	writeMu       sync.Mutex
	writtenFrames int
	writeErr      error
}

func (c *paddingConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()
	for c.readFrames < paddedFrames || c.payload > 0 || c.skip > 0 {
		n, err := c.Conn.Read(p)
		decoded := c.unpad(p[:n])
		if err == io.EOF && (c.headerLen != 0 || c.payload != 0 || c.skip != 0) {
			err = io.ErrUnexpectedEOF
		}
		if decoded != 0 || err != nil {
			return decoded, err
		}
	}
	return c.Conn.Read(p)
}

// Compact in place, retaining only the framing state across short reads.
func (c *paddingConn) unpad(p []byte) int {
	in := p
	out := 0
	for len(in) > 0 {
		switch {
		case c.payload > 0:
			n := min(len(in), c.payload)
			out += copy(p[out:], in[:n])
			in = in[n:]
			c.payload -= n
		case c.skip > 0:
			n := min(len(in), c.skip)
			in = in[n:]
			c.skip -= n
		case c.readFrames == paddedFrames:
			return out + copy(p[out:], in)
		default:
			n := copy(c.header[c.headerLen:], in)
			in = in[n:]
			c.headerLen += n
			if c.headerLen == len(c.header) {
				c.payload = int(binary.BigEndian.Uint16(c.header[:2]))
				c.skip = int(c.header[2])
				c.readFrames++
				c.headerLen = 0
			}
		}
	}
	return out
}

func (c *paddingConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	written := 0
	for len(p) > 0 && c.writtenFrames < paddedFrames {
		padding := randv2.IntN(256)
		size := min(len(p), frameSize-3-padding)
		frame := pool.Get(3 + size + padding)
		binary.BigEndian.PutUint16(frame, uint16(size))
		frame[2] = byte(padding)
		copy(frame[3:], p[:size])
		for i := 3 + size; i < len(frame); i++ {
			frame[i] = 0
		}
		n, err := c.Conn.Write(frame)
		_ = pool.Put(frame)
		if n != len(frame) && err == nil {
			err = io.ErrShortWrite
		}
		if err != nil {
			// A partial frame cannot be followed by a new frame header.
			c.writeErr = err
			if n > 3 {
				written += min(n-3, size)
			}
			return written, err
		}
		c.writtenFrames++
		written += size
		p = p[size:]
	}
	if len(p) == 0 {
		return written, nil
	}
	n, err := c.Conn.Write(p)
	return written + n, err
}

func (c *paddingConn) Upstream() any { return c.Conn }

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
