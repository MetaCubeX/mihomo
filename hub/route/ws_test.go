package route

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/mihomo/log"

	"github.com/metacubex/http"
)

func dialTestWS(t *testing.T, handler http.HandlerFunc, target string) (net.Conn, *bufio.Reader, <-chan struct{}) {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	handlerDone := make(chan struct{})
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer close(handlerDone)
			handler(w, r)
		}),
	}
	go func() {
		_ = srv.Serve(ln)
	}()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})

	conn, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() {
		_ = conn.Close()
	})

	req := "GET " + target + " HTTP/1.1\r\n" +
		"Host: " + ln.Addr().String() + "\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
		"Sec-WebSocket-Version: 13\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		t.Fatalf("write handshake: %v", err)
	}

	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read status line: %v", err)
	}
	if !strings.Contains(statusLine, "101") {
		t.Fatalf("expected 101 Switching Protocols, got %q", statusLine)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read header: %v", err)
		}
		if line == "\r\n" {
			break
		}
	}

	return conn, br, handlerDone
}

func writeMaskedClientFrame(t *testing.T, w io.Writer, op byte, payload []byte) {
	t.Helper()
	mask := [4]byte{0x12, 0x34, 0x56, 0x78}
	var buf bytes.Buffer
	buf.WriteByte(0x80 | op)
	switch {
	case len(payload) < 126:
		buf.WriteByte(0x80 | byte(len(payload)))
	case len(payload) < 65536:
		buf.WriteByte(0x80 | 126)
		var ext [2]byte
		binary.BigEndian.PutUint16(ext[:], uint16(len(payload)))
		buf.Write(ext[:])
	default:
		t.Fatalf("payload too large for test helper")
	}
	buf.Write(mask[:])
	masked := make([]byte, len(payload))
	for i, b := range payload {
		masked[i] = b ^ mask[i%4]
	}
	buf.Write(masked)
	if _, err := w.Write(buf.Bytes()); err != nil {
		t.Fatalf("write client frame: %v", err)
	}
}

func readServerFrame(t *testing.T, r *bufio.Reader) (byte, []byte) {
	t.Helper()
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		t.Fatalf("read frame header: %v", err)
	}
	op := hdr[0] & 0x0f
	if hdr[1]&0x80 != 0 {
		t.Fatalf("server frame must not be masked")
	}
	length := uint64(hdr[1] & 0x7f)
	switch length {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			t.Fatalf("read ext16: %v", err)
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			t.Fatalf("read ext64: %v", err)
		}
		length = binary.BigEndian.Uint64(ext[:])
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		t.Fatalf("read payload: %v", err)
	}
	return op, payload
}

func TestGetLogsWebSocketPingPongAndCloseDuringSilence(t *testing.T) {
	conn, br, handlerDone := dialTestWS(t, getLogs, "/logs?level=error")
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	// Send Ping during a silent period (no error logs emitted).
	wantPayload := []byte("keepalive-ping")
	writeMaskedClientFrame(t, conn, wsOpPing, wantPayload)

	op, gotPayload := readServerFrame(t, br)
	if op != wsOpPong {
		t.Fatalf("expected Pong opcode %#x, got %#x", wsOpPong, op)
	}
	if !bytes.Equal(gotPayload, wantPayload) {
		t.Fatalf("expected Pong payload %q, got %q", wantPayload, gotPayload)
	}

	// Verify log streaming still works after Ping/Pong.
	log.Errorln("ws-log-test-marker")
	op, logPayload := readServerFrame(t, br)
	if op != wsOpText {
		t.Fatalf("expected Text opcode %#x, got %#x", wsOpText, op)
	}
	if !strings.Contains(string(logPayload), "ws-log-test-marker") {
		t.Fatalf("expected log frame containing marker, got %q", string(logPayload))
	}

	// Send Close frame during silence and verify server echoes Close and handler exits.
	closeCode := []byte{0x03, 0xe8} // 1000 Normal Closure
	writeMaskedClientFrame(t, conn, wsOpClose, closeCode)

	op, gotClose := readServerFrame(t, br)
	if op != wsOpClose {
		t.Fatalf("expected Close opcode %#x, got %#x", wsOpClose, op)
	}
	if !bytes.Equal(gotClose, closeCode) {
		t.Fatalf("expected Close code %x, got %x", closeCode, gotClose)
	}

	select {
	case <-handlerDone:
	case <-time.After(2 * time.Second):
		t.Fatalf("getLogs handler did not exit after client Close frame")
	}
}
