package naive

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"testing/iotest"

	"github.com/metacubex/http"
	"github.com/stretchr/testify/require"
)

func TestNaivePaddingNegotiation(t *testing.T) {
	for _, tc := range []struct {
		name, offer, reply    string
		legacy, padded, valid bool
	}{
		{"plain", "", "", false, false, true},
		{"legacy", "", "", true, true, true},
		{"current", "1, 0", "1", true, true, true},
		{"explicit", "1", "1", false, true, true},
		{"disabled", " 0 , 1", "0", true, false, true},
		{"unknown", "7, 1", "", true, false, false},
		{"empty-first", ", 1", "", false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, resp := make(http.Header), make(http.Header)
			if tc.legacy {
				req.Set("Padding", "legacy")
			}
			if tc.offer != "" {
				req.Set("Padding-Type-Request", tc.offer)
			}
			padded, ok := negotiatePadding(req, resp)
			require.Equal(t, tc.valid, ok)
			require.Equal(t, tc.padded, padded)
			require.Equal(t, tc.reply, resp.Get("Padding-Type-Reply"))
			if padded {
				require.Regexp(t, "^[!#$()+<>?@\\[\\]^`{}]{16}~{14,46}$", resp.Get("Padding"))
			} else {
				require.Empty(t, resp.Get("Padding"))
			}
		})
	}
}

type testConn struct {
	net.Conn
	r io.Reader
	w io.Writer
}

func (c testConn) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c testConn) Write(p []byte) (int, error) { return c.w.Write(p) }

func TestNaivePaddingRead(t *testing.T) {
	// Use an independent wire image. Empty frames count, padding bytes
	// need not be zero and the ninth chunk is raw even if it looks framed.
	var wire, want bytes.Buffer
	for i, size := range []int{0, 5, 2, 0, 65535, 1023, 1, 4} {
		payload := bytes.Repeat([]byte{byte(i)}, size)
		padding := 255
		if i%2 == 0 {
			padding = 0
		}
		wire.Write([]byte{byte(size >> 8), byte(size), byte(padding)})
		wire.Write(payload)
		wire.Write(bytes.Repeat([]byte{0xee}, padding))
		want.Write(payload)
	}
	wire.WriteString("\x00\x01\x02raw")
	want.WriteString("\x00\x01\x02raw")

	for _, r := range []io.Reader{
		bytes.NewReader(wire.Bytes()),
		iotest.OneByteReader(bytes.NewReader(wire.Bytes())),
		iotest.DataErrReader(bytes.NewReader(wire.Bytes())),
	} {
		conn := &paddingConn{Conn: testConn{r: r}}
		got, err := io.ReadAll(conn)
		require.NoError(t, err)
		require.True(t, bytes.Equal(want.Bytes(), got))
	}
	for _, truncated := range []string{"\x00", "\x00\x01", "\x00\x02\x00a", "\x00\x01\x02ab"} {
		conn := &paddingConn{Conn: testConn{r: bytes.NewBufferString(truncated)}}
		_, err := io.ReadAll(conn)
		require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	}
}

func TestNaivePaddingWrite(t *testing.T) {
	var wire, want, got bytes.Buffer
	conn := &paddingConn{Conn: testConn{w: &wire}}
	for _, size := range []int{0, 1, 17, 6*65536 + 12345, 10} {
		payload := bytes.Repeat([]byte{byte(size)}, size)
		n, err := conn.Write(payload)
		require.NoError(t, err)
		require.Equal(t, size, n)
		want.Write(payload)
	}
	for i := 0; i < 8; i++ {
		header := wire.Next(3)
		require.Len(t, header, 3)
		size, pad := int(binary.BigEndian.Uint16(header)), int(header[2])
		require.Positive(t, size)
		require.LessOrEqual(t, 3+size+pad, 65536)
		got.Write(wire.Next(size))
		require.Equal(t, make([]byte, pad), wire.Next(pad))
	}
	got.Write(wire.Bytes())
	require.True(t, bytes.Equal(want.Bytes(), got.Bytes()))
}

type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) { return 4, nil }

func TestNaivePaddingShortWrite(t *testing.T) {
	conn := &paddingConn{Conn: testConn{w: shortWriter{}}}
	n, err := conn.Write([]byte("payload"))
	require.Equal(t, 1, n)
	require.ErrorIs(t, err, io.ErrShortWrite)
	n, err = conn.Write([]byte("again"))
	require.Zero(t, n)
	require.ErrorIs(t, err, io.ErrShortWrite)
}
