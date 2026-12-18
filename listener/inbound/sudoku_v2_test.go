package inbound_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/inbound"
	"github.com/metacubex/mihomo/transport/sudoku/tsudoku/session"

	"github.com/stretchr/testify/assert"
)

var (
	sudokuV2ServerKey, sudokuV2ServerPub = session.GenerateKey()
	sudokuV2UserKey, _                   = session.GenerateKey()
	sudokuV2Credential, _                = session.Credential(sudokuV2UserKey)
)

func sudokuV2Options() (inbound.SudokuOption, outbound.SudokuOption) {
	return inbound.SudokuOption{
			Key:   sudokuV2ServerKey,
			Users: []inbound.SudokuUser{{Key: sudokuV2Credential, Alias: "test"}},
		}, outbound.SudokuOption{
			Key:       sudokuV2UserKey,
			ServerKey: sudokuV2ServerPub,
		}
}

// testInboundSudokuV2 runs the TCP tests through a version 2 inbound, and
// a UDP echo: the test tunnel reflects every datagram back to its source.
func testInboundSudokuV2(t *testing.T, inboundOptions inbound.SudokuOption, outboundOptions outbound.SudokuOption) {
	t.Parallel()

	inboundOptions.BaseOption = inbound.BaseOption{
		NameStr: "sudoku_v2_inbound",
		Listen:  "127.0.0.1",
		Port:    "0",
	}
	in, err := inbound.NewSudoku(&inboundOptions)
	if !assert.NoError(t, err) {
		return
	}

	tunnel := NewHttpTestTunnel()
	defer tunnel.Close()
	tunnel.HandleUDPPacketFn = func(packet C.UDPPacket, metadata *C.Metadata) {
		defer packet.Drop()
		if !assert.Equal(t, C.SUDOKU, metadata.Type) {
			return
		}
		_, err := packet.WriteBack(packet.Data(), metadata.UDPAddr())
		assert.NoError(t, err)
	}

	if !listenV2(t, in, tunnel) {
		return
	}
	defer in.Close()

	addrPort, err := netip.ParseAddrPort(in.Address())
	if !assert.NoError(t, err) {
		return
	}

	outboundOptions.Name = "sudoku_v2_outbound"
	outboundOptions.Server = addrPort.Addr().String()
	outboundOptions.Port = int(addrPort.Port())
	outboundOptions.DialerForAPI = tunnel.NewDialer()
	outboundOptions.TunnelForAPI = tunnel

	out, err := outbound.NewSudoku(outboundOptions)
	if !assert.NoError(t, err) {
		return
	}
	defer out.Close()

	tunnel.DoTest(t, out)
	testSudokuV2UDP(t, out)

	testSingMux(t, tunnel, out)
}

// listenV2 listens, retrying while the port just taken for TCP is still
// held by another test's UDP socket: an inbound serves both on one number.
func listenV2(t *testing.T, in *inbound.Sudoku, tunnel C.Tunnel) bool {
	t.Helper()
	var err error
	for i := 0; i < 10; i++ {
		if err = in.Listen(tunnel); err == nil {
			return true
		}
		// Windows can report either error when UDP cannot bind
		// the ephemeral port selected for TCP.
		const (
			wsaAccessDenied = syscall.Errno(10013)
			wsaAddrInUse    = syscall.Errno(10048)
		)
		var op *net.OpError
		windowsConflict := runtime.GOOS == "windows" && errors.As(err, &op) &&
			op.Op == "listen" && op.Net == "udp" &&
			(errors.Is(op.Err, wsaAccessDenied) || errors.Is(op.Err, wsaAddrInUse))
		if !errors.Is(err, syscall.EADDRINUSE) && !windowsConflict {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	return assert.NoError(t, err)
}

func testSudokuV2UDP(t *testing.T, out C.ProxyAdapter) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	target := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53}
	pc, err := out.ListenPacketContext(ctx, &C.Metadata{
		NetWork: C.UDP,
		DstIP:   netip.MustParseAddr("127.0.0.1"),
		DstPort: 53,
	})
	if !assert.NoError(t, err) {
		return
	}
	defer pc.Close()

	for round := 0; round < 5; round++ {
		message := make([]byte, 1200)
		_, err = rand.Read(message)
		if !assert.NoError(t, err) {
			return
		}
		_, err = pc.WriteTo(message, target)
		if !assert.NoError(t, err) {
			return
		}

		received := make([]byte, 2048)
		if !assert.NoError(t, pc.SetReadDeadline(time.Now().Add(10*time.Second))) {
			return
		}
		n, from, err := pc.ReadFrom(received)
		if !assert.NoError(t, err, "round %d", round) {
			return
		}
		assert.Equal(t, target.String(), from.String())
		assert.True(t, bytes.Equal(message, received[:n]), "round %d payload mismatch", round)
	}
}

func TestInboundSudokuV2_Basic(t *testing.T) {
	inboundOptions, outboundOptions := sudokuV2Options()
	testInboundSudokuV2(t, inboundOptions, outboundOptions)
}

func TestInboundSudokuV2_Padding(t *testing.T) {
	inboundOptions, outboundOptions := sudokuV2Options()
	inboundOptions.PaddingRate = 0.2
	outboundOptions.PaddingRate = 0.3
	testInboundSudokuV2(t, inboundOptions, outboundOptions)
}

func TestInboundSudokuV2_UDPOff(t *testing.T) {
	inboundOptions, outboundOptions := sudokuV2Options()
	inboundOptions.UDPMode = "off"
	outboundOptions.UDPMode = "off"
	testInboundSudokuV2(t, inboundOptions, outboundOptions)
}

func TestInboundSudokuV2_UDPForce(t *testing.T) {
	inboundOptions, outboundOptions := sudokuV2Options()
	outboundOptions.UDPMode = "force"
	testInboundSudokuV2(t, inboundOptions, outboundOptions)
}

func TestInboundSudokuV2_ServerUDPForce(t *testing.T) {
	inboundOptions, outboundOptions := sudokuV2Options()
	inboundOptions.UDPMode = "force"
	outboundOptions.UDPMode = "force"
	testInboundSudokuV2(t, inboundOptions, outboundOptions)
}

func TestInboundSudokuV2_Entropy(t *testing.T) {
	inboundOptions, outboundOptions := sudokuV2Options()
	outboundOptions.TableType = "prefer_entropy"
	testInboundSudokuV2(t, inboundOptions, outboundOptions)
}

func TestInboundSudokuV2_HTTPMask(t *testing.T) {
	inboundOptions, outboundOptions := sudokuV2Options()
	inboundOptions.HTTPMaskOptions = &inbound.SudokuHTTPMaskOptions{}
	outboundOptions.HTTPMaskOptions = &outbound.SudokuHTTPMaskOptions{Host: "example.com"}
	testInboundSudokuV2(t, inboundOptions, outboundOptions)
}
