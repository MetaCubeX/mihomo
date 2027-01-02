package sing_hysteria2

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	LC "github.com/metacubex/mihomo/listener/config"
	"github.com/metacubex/mihomo/log"

	"github.com/metacubex/quic-go"
	qtls "github.com/metacubex/sing-quic"
	"github.com/metacubex/sing-quic/hysteria2"
	M "github.com/metacubex/sing/common/metadata"
	"github.com/metacubex/tls"
)

type testListenConfig struct{}

func (testListenConfig) Listen(ctx context.Context, network, address string) (net.Listener, error) {
	return net.Listen(network, address)
}

func (testListenConfig) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	return net.ListenPacket(network, address)
}

type clientFirstTunnel struct{ C.Tunnel }

func (clientFirstTunnel) HandleTCPConn(conn net.Conn, metadata *C.Metadata) {
	defer conn.Close()
	buf := make([]byte, len("ping"))
	if _, err := io.ReadFull(conn, buf); err != nil {
		return
	}
	_, _ = conn.Write(append([]byte("reply:"), buf...))
}

func TestTCPResponseBeforeClientPayload(t *testing.T) {
	for _, fastOpen := range []bool{false, true} {
		t.Run(fmt.Sprintf("fastOpen=%v", fastOpen), func(t *testing.T) {
			l, err := New(LC.Hysteria2Server{Listen: "127.0.0.1:0", Users: map[string]string{"user": "password"}}, testListenConfig{}, clientFirstTunnel{})
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()

			var qc *quic.Conn
			client, err := hysteria2.NewClient(hysteria2.ClientOptions{
				Context:       context.Background(),
				Logger:        log.SingLogger,
				Password:      "password",
				ServerAddress: M.SocksaddrFromNet(l.udpListeners[0].LocalAddr()),
				TLSConfig:     &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}},
				QuicDialer: qtls.QuicDialerFunc(func(ctx context.Context, addr string, _ qtls.PacketDialer, tlsCfg *tls.Config, cfg *quic.Config, _ bool) (net.PacketConn, *quic.Conn, error) {
					pc, err := net.ListenPacket("udp", "127.0.0.1:0")
					if err != nil {
						return nil, nil, err
					}
					ra, err := net.ResolveUDPAddr("udp", addr)
					if err != nil {
						pc.Close()
						return nil, nil, err
					}
					qc, err = quic.Dial(ctx, pc, ra, tlsCfg, cfg)
					if err != nil {
						pc.Close()
						return nil, nil, err
					}
					return pc, qc, nil
				}),
			})
			if err != nil {
				t.Fatal(err)
			}
			defer client.CloseWithError(nil)

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			conn, err := client.DialConn(ctx, M.ParseSocksaddr("127.0.0.1:80"))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()

			stream, err := qc.OpenStreamSync(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer stream.Close()
			_ = stream.SetDeadline(time.Now().Add(3 * time.Second))

			// TCP request: frame type 0x401, address, empty padding.
			const address = "127.0.0.1:80"
			request := []byte{0x44, 0x01, byte(len(address))}
			request = append(request, address...)
			request = append(request, 0)
			if fastOpen {
				request = append(request, "ping"...)
			}
			if _, err := stream.Write(request); err != nil {
				t.Fatal(err)
			}

			var header [3]byte
			if _, err := io.ReadFull(stream, header[:]); err != nil {
				t.Fatalf("reading TCP response before sending client payload: %v", err)
			}
			if header[0] != 0 || header[1] != 0 {
				t.Fatalf("unexpected TCP response: %x", header)
			}
			paddingLen := int(header[2])
			switch header[2] >> 6 {
			case 1:
				var b [1]byte
				if _, err := io.ReadFull(stream, b[:]); err != nil {
					t.Fatal(err)
				}
				paddingLen = int(header[2]&0x3f)<<8 | int(b[0])
			case 2:
				var b [4]byte
				b[0] = header[2] & 0x3f
				if _, err := io.ReadFull(stream, b[1:]); err != nil {
					t.Fatal(err)
				}
				paddingLen = int(binary.BigEndian.Uint32(b[:]))
			case 3:
				t.Fatal("unexpected padding length encoding")
			}
			if _, err := io.ReadFull(stream, make([]byte, paddingLen)); err != nil {
				t.Fatal(err)
			}

			if !fastOpen {
				if _, err := stream.Write([]byte("ping")); err != nil {
					t.Fatal(err)
				}
			}
			reply := make([]byte, len("reply:ping"))
			if _, err := io.ReadFull(stream, reply); err != nil {
				t.Fatal(err)
			}
			if string(reply) != "reply:ping" {
				t.Fatalf("unexpected reply: %q", reply)
			}
		})
	}
}
