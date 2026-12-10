//go:build unix

package openvpn

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"syscall"
	"testing"
)

type blockingSyscallWriteResultConn struct {
	err       error
	closed    chan struct{}
	closeOnce sync.Once
}

func (c *blockingSyscallWriteResultConn) Read([]byte) (int, error) {
	<-c.closed
	return 0, net.ErrClosed
}
func (c *blockingSyscallWriteResultConn) Write([]byte) (int, error) { return 0, c.err }
func (c *blockingSyscallWriteResultConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}
func (*blockingSyscallWriteResultConn) LocalAddr() net.Addr                 { return dummyAddr("local") }
func (*blockingSyscallWriteResultConn) RemoteAddr() net.Addr                { return dummyAddr("remote") }
func (*blockingSyscallWriteResultConn) SyscallConn() (syscall.RawConn, error) { return nil, nil }

func TestDatagramPacketIOTerminalUnixSocketErrors(t *testing.T) {
	packet := []byte("packet")
	terminalErrs := []struct {
		name  string
		errno syscall.Errno
	}{
		{name: "EADDRNOTAVAIL", errno: syscall.EADDRNOTAVAIL},
		{name: "EBADF", errno: syscall.EBADF},
		{name: "ENOTSOCK", errno: syscall.ENOTSOCK},
		{name: "ENOTCONN", errno: syscall.ENOTCONN},
		{name: "EPIPE", errno: syscall.EPIPE},
	}

	for _, tc := range terminalErrs {
		t.Run(tc.name, func(t *testing.T) {
			wrappedErr := &net.OpError{
				Op:  "write",
				Net: "udp",
				Err: os.NewSyscallError("write", tc.errno),
			}
			err := NewDatagramPacketIO(&syscallWriteResultConn{&writeResultConn{err: wrappedErr}}).WritePacket(packet)
			if !errors.Is(err, tc.errno) {
				t.Fatalf("WritePacket error = %v, want %v", err, tc.errno)
			}
			if errors.Is(err, errPacketDropped) {
				t.Fatalf("terminal socket error %s was misclassified as packet drop: %v", tc.name, err)
			}
		})
	}
}

func TestEstablishedClientWriteTerminatesOnAddrNotAvail(t *testing.T) {
	wrappedErr := &net.OpError{
		Op:  "write",
		Net: "udp",
		Err: os.NewSyscallError("write", syscall.EADDRNOTAVAIL),
	}
	conn := &blockingSyscallWriteResultConn{
		err:    wrappedErr,
		closed: make(chan struct{}),
	}
	packetIO := NewDatagramPacketIO(conn)
	client, err := NewClient(&ClientConfig{}, packetIO)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	client.mux.markInitialPacketReceived()
	keys := &KeyMaterial{
		SendCipherKey: bytes.Repeat([]byte{0x11}, 16),
		SendHMACKey:   bytes.Repeat([]byte{0x22}, maxHMACKeyLength),
		RecvCipherKey: bytes.Repeat([]byte{0x33}, 16),
		RecvHMACKey:   bytes.Repeat([]byte{0x44}, maxHMACKeyLength),
	}
	data, err := NewDataChannel(keys, CipherAES128GCM, AuthSHA256, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	client.installDataChannel(data)

	err = client.WriteIPPacket(context.Background(), []byte{0x45, 0, 0, 20})
	if !errors.Is(err, syscall.EADDRNOTAVAIL) {
		t.Fatalf("WriteIPPacket error = %v, want %v", err, syscall.EADDRNOTAVAIL)
	}
	if errors.Is(err, errPacketDropped) {
		t.Fatalf("WriteIPPacket retained packet-dropped classification: %v", err)
	}
	select {
	case <-client.mux.done:
		if !errors.Is(client.mux.terminalError(), syscall.EADDRNOTAVAIL) {
			t.Fatalf("mux terminal error = %v, want %v", client.mux.terminalError(), syscall.EADDRNOTAVAIL)
		}
	default:
		t.Fatal("EADDRNOTAVAIL on established UDP socket did not terminate PacketMux")
	}
}
