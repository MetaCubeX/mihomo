package sudoku

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	sudokuobfs "github.com/metacubex/mihomo/transport/sudoku/obfs/sudoku"
)

// echoThroughTunnel opens a TCP session on an established client tunnel, sends payload
// and expects the server to echo it back unchanged.
func echoThroughTunnel(t *testing.T, cConn net.Conn, target string, payload []byte) {
	t.Helper()

	addrBuf, err := EncodeAddress(target)
	if err != nil {
		t.Fatalf("encode addr: %v", err)
	}
	if err := WriteKIPMessage(cConn, KIPTypeOpenTCP, addrBuf); err != nil {
		t.Fatalf("write addr: %v", err)
	}

	writeErr := make(chan error, 1)
	go func() {
		// Uneven chunk sizes exercise the residual-group flush at the end of every Write.
		rest := payload
		sizes := []int{1, 2, 3, 5, 7, 4096, 13, 32 * 1024}
		for i := 0; len(rest) > 0; i++ {
			n := sizes[i%len(sizes)]
			if n > len(rest) {
				n = len(rest)
			}
			if _, err := cConn.Write(rest[:n]); err != nil {
				writeErr <- err
				return
			}
			rest = rest[n:]
		}
		writeErr <- nil
	}()

	got := make([]byte, len(payload))
	if _, err := io.ReadFull(cConn, got); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if err := <-writeErr; err != nil {
		t.Fatalf("write payload: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echo mismatch")
	}
}

func echoSession(target string) func(*ServerSession) error {
	return func(s *ServerSession) error {
		if s.Type != SessionTypeTCP {
			return fmt.Errorf("unexpected session type: %v", s.Type)
		}
		if s.Target != target {
			return fmt.Errorf("target mismatch: %s", s.Target)
		}
		// The copy ends when the client closes the tunnel; that is not a failure.
		_, _ = io.Copy(s.Conn, s.Conn)
		return nil
	}
}

func randomPayload(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand: %v", err)
	}
	return b
}

// The server needs no setting: it must accept both pure and packed uplink clients.
func TestPackedUplink_ServerAutoDetect(t *testing.T) {
	tests := []struct {
		name   string
		mode   string
		pure   bool
		packed bool
		rotate bool
	}{
		{name: "ASCII_PackedDown_PackedUp", mode: "prefer_ascii", pure: false, packed: true},
		{name: "ASCII_PureDown_PackedUp", mode: "prefer_ascii", pure: true, packed: true},
		{name: "Entropy_PackedDown_PackedUp", mode: "prefer_entropy", pure: false, packed: true},
		{name: "Directional_PackedUp", mode: "up_ascii_down_entropy", pure: false, packed: true},
		{name: "Directional_PureDown_PackedUp", mode: "up_entropy_down_ascii", pure: true, packed: true},
		{name: "Rotation_PackedUp", mode: "prefer_entropy", pure: false, packed: true, rotate: true},
		{name: "ASCII_PureUp_Unchanged", mode: "prefer_ascii", pure: false, packed: false},
		{name: "Rotation_PureUp_Unchanged", mode: "prefer_entropy", pure: true, packed: false, rotate: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key := "packed-uplink-key-" + tt.name
			target := "8.8.8.8:53"

			serverCfg := DefaultConfig()
			serverCfg.Key = key
			serverCfg.AEADMethod = "chacha20-poly1305"
			serverCfg.PaddingMin = 5
			serverCfg.PaddingMax = 15
			serverCfg.EnablePureDownlink = tt.pure
			serverCfg.HandshakeTimeoutSeconds = 5
			serverCfg.DisableHTTPMask = true
			if tt.rotate {
				t1, err := sudokuobfs.NewTableWithCustom(ClientAEADSeed(key), tt.mode, "xpxvvpvv")
				if err != nil {
					t.Fatalf("t1: %v", err)
				}
				t2, err := sudokuobfs.NewTableWithCustom(ClientAEADSeed(key), tt.mode, "vxpvxvvp")
				if err != nil {
					t.Fatalf("t2: %v", err)
				}
				serverCfg.Tables = []*sudokuobfs.Table{t1, t2}
			} else {
				table, err := sudokuobfs.NewTableWithCustom(ClientAEADSeed(key), tt.mode, "")
				if err != nil {
					t.Fatalf("table: %v", err)
				}
				serverCfg.Table = table
			}

			clientCfg := DefaultConfig()
			*clientCfg = *serverCfg
			clientCfg.ServerAddress = "example.com:443"
			clientCfg.PackedUplink = tt.packed

			payload := randomPayload(t, 256*1024)
			for i := 0; i < 4; i++ {
				serverConn, clientConn := net.Pipe()
				serverErr := make(chan error, 1)
				go func() {
					defer close(serverErr)
					defer serverConn.Close()
					c, meta, err := ServerHandshake(serverConn, serverCfg)
					if err != nil {
						serverErr <- err
						return
					}
					defer c.Close()
					session, err := ReadServerSession(c, meta)
					if err != nil {
						serverErr <- err
						return
					}
					if err := echoSession(target)(session); err != nil {
						serverErr <- err
					}
				}()

				cConn, err := ClientHandshake(clientConn, clientCfg)
				if err != nil {
					t.Fatalf("client handshake: %v", err)
				}
				echoThroughTunnel(t, cConn, target, payload)
				_ = cConn.Close()
				if err := <-serverErr; err != nil {
					t.Fatalf("server: %v", err)
				}
			}
		})
	}
}

// Packed uplink must also work when the handshake rides in the HTTP mask early payload.
func TestPackedUplink_HTTPMaskEarlyHandshake(t *testing.T) {
	for _, mode := range []string{"stream", "poll", "ws"} {
		for _, pure := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s_pureDown=%v", mode, pure), func(t *testing.T) {
				key := "packed-uplink-early-" + mode
				target := "1.1.1.1:80"

				serverCfg := newTunnelTestTable(t, key)
				serverCfg.HTTPMaskMode = mode
				serverCfg.EnablePureDownlink = pure
				serverCfg.PaddingMin = 5
				serverCfg.PaddingMax = 15

				addr, stop, errCh := startTunnelServer(t, serverCfg, echoSession(target))
				defer stop()

				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()

				clientCfg := *serverCfg
				clientCfg.ServerAddress = addr
				clientCfg.PackedUplink = true

				handshakeCfg := clientCfg
				handshakeCfg.DisableHTTPMask = true
				tunnelConn, err := DialHTTPMaskTunnel(ctx, clientCfg.ServerAddress, &clientCfg, (&net.Dialer{}).DialContext, func(raw net.Conn) (net.Conn, error) {
					return ClientHandshake(raw, &handshakeCfg)
				})
				if err != nil {
					t.Fatalf("dial tunnel: %v", err)
				}

				size := 128 * 1024
				if mode == "poll" {
					size = 16 * 1024
				}
				echoThroughTunnel(t, tunnelConn, target, randomPayload(t, size))
				_ = tunnelConn.Close()

				stop()
				for err := range errCh {
					t.Fatalf("server error: %v", err)
				}
			})
		}
	}
}

// The packed uplink must put noticeably fewer bytes on the wire than the pure one.
func TestPackedUplink_WireSize(t *testing.T) {
	table, err := sudokuobfs.NewTableWithCustom("wire-size-seed", "prefer_entropy", "")
	if err != nil {
		t.Fatalf("table: %v", err)
	}
	payload := randomPayload(t, 64*1024)

	measure := func(packed bool) int {
		mem := newEarlyMemoryConn(nil)
		var w io.Writer
		if packed {
			w = sudokuobfs.NewPackedConn(mem, table, 5, 15)
		} else {
			w = sudokuobfs.NewConn(mem, table, 5, 15, false)
		}
		for off := 0; off < len(payload); off += 16 * 1024 {
			if _, err := w.Write(payload[off : off+16*1024]); err != nil {
				t.Fatalf("write: %v", err)
			}
		}
		return len(mem.Written())
	}

	pure, packed := measure(false), measure(true)
	t.Logf("wire bytes for %d data bytes: pure=%d packed=%d", len(payload), pure, packed)
	if packed*2 > pure {
		t.Fatalf("packed uplink not smaller enough: pure=%d packed=%d", pure, packed)
	}

	// And the packed bytes must decode back to the original payload.
	mem := newEarlyMemoryConn(nil)
	pw := sudokuobfs.NewPackedConn(mem, table, 5, 15)
	if _, err := pw.Write(payload); err != nil {
		t.Fatalf("write: %v", err)
	}
	pr := sudokuobfs.NewPackedConn(newEarlyMemoryConn(mem.Written()), table, 5, 15)
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(pr, got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("decode mismatch")
	}
}
