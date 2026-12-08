package snell

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	LC "github.com/metacubex/mihomo/listener/config"
	"github.com/metacubex/mihomo/transport/snell"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type peekTunnel struct {
	handleTCPConn func(conn net.Conn, metadata *C.Metadata)
}

func (t *peekTunnel) HandleTCPConn(conn net.Conn, metadata *C.Metadata) {
	t.handleTCPConn(conn, metadata)
}

func (t *peekTunnel) HandleUDPPacket(packet C.UDPPacket, metadata *C.Metadata) {
	packet.Drop()
}

func (t *peekTunnel) NatTable() C.NatTable {
	return nil
}

var _ C.Tunnel = (*peekTunnel)(nil)

// captureConn only collects what the Snell client stream writes, so a request
// can be replayed over TCP byte by byte.
type captureConn struct {
	bytes.Buffer
}

func (c *captureConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (c *captureConn) Close() error                     { return nil }
func (c *captureConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *captureConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *captureConn) SetDeadline(time.Time) error      { return nil }
func (c *captureConn) SetReadDeadline(time.Time) error  { return nil }
func (c *captureConn) SetWriteDeadline(time.Time) error { return nil }

// clientRequest encodes one Snell TCP request (header plus payload) and returns
// the bytes of the header record and of the payload record separately.
func clientRequest(t *testing.T, version int, mode snell.V6Mode, psk, payload []byte) (header, frame []byte) {
	t.Helper()

	capture := &captureConn{}
	var client *snell.Snell
	if version >= snell.Version6 {
		client = snell.StreamConnV6(capture, psk, mode)
	} else {
		client = snell.StreamConn(capture, psk, version)
	}

	require.NoError(t, snell.WriteHeader(client, "example.com", 80, version, false, nil))
	header = append([]byte(nil), capture.Bytes()...)

	capture.Reset()
	_, err := client.Write(payload)
	require.NoError(t, err)
	frame = append([]byte(nil), capture.Bytes()...)
	return header, frame
}

// TestHandleConnReadDeadlineKeepsRecordsInSync reproduces a fragmented first
// payload record while the tunnel stops its sniffing peek with SetReadDeadline:
// the deadline must abort only the peek and neither drop nor reorder the bytes
// of the record that is still in flight.
func TestHandleConnReadDeadlineKeepsRecordsInSync(t *testing.T) {
	psk := []byte("test-psk-for-split-repro")
	payload := make([]byte, 512)
	for i := range payload {
		payload[i] = byte(i)
	}

	testCases := []struct {
		name    string
		version int
		mode    snell.V6Mode
	}{
		{"v4", snell.Version4, snell.V6ModeDefault},
		{"v6-default", snell.Version6, snell.V6ModeDefault},
		{"v6-unshaped", snell.Version6, snell.V6ModeUnshaped},
	}

	for _, tc := range testCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			header, frame := clientRequest(t, tc.version, tc.mode, psk, payload)

			ln, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			defer ln.Close()

			peekStarted := make(chan struct{})
			firstFragmentSent := make(chan struct{})
			restAllowed := make(chan struct{})
			peekResult := make(chan error, 1)
			resultCh := make(chan error, 1)

			tunnel := &peekTunnel{handleTCPConn: func(conn net.Conn, metadata *C.Metadata) {
				defer conn.Close()

				// mimic tunnel.handleTCPConn: the sniffing peek is bounded by a
				// deadline and stopped with SetReadDeadline once the dial is done.
				peekErr := make(chan error, 1)
				go func() {
					_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
					one := make([]byte, 1)
					_, err := conn.Read(one)
					peekErr <- err
					_ = conn.SetReadDeadline(time.Time{})
				}()
				close(peekStarted)

				<-firstFragmentSent
				time.Sleep(100 * time.Millisecond) // the peek now waits inside the split record
				_ = conn.SetReadDeadline(time.Now())
				peekResult <- <-peekErr
				_ = conn.SetReadDeadline(time.Time{})

				close(restAllowed)
				got := make([]byte, len(payload))
				_, err := io.ReadFull(conn, got)
				if err == nil && !bytes.Equal(got, payload) {
					err = io.ErrUnexpectedEOF
				}
				resultCh <- err
			}}

			listener := &Listener{config: LC.SnellServer{Psk: string(psk), Version: tc.version}, v6Mode: tc.mode}
			go func() {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				listener.HandleConn(conn, tunnel)
			}()

			client, err := net.Dial("tcp", ln.Addr().String())
			require.NoError(t, err)
			defer client.Close()

			_, err = client.Write(header)
			require.NoError(t, err)

			<-peekStarted
			_, err = client.Write(frame[:5]) // split inside the payload record
			require.NoError(t, err)
			close(firstFragmentSent)

			<-restAllowed
			_, err = client.Write(frame[5:])
			require.NoError(t, err)

			assert.Error(t, <-peekResult, "the peek must be stopped by the read deadline")
			select {
			case err := <-resultCh:
				assert.NoError(t, err, "the payload record must survive the read deadline")
			case <-time.After(5 * time.Second):
				t.Fatal("timeout waiting for the payload record")
			}
		})
	}
}
