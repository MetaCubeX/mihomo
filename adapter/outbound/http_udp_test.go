package outbound

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"

	"github.com/metacubex/http"
	"github.com/metacubex/quic-go/quicvarint"
)

// startBindServer accepts one bound UDP tunnel, acknowledges contexts and
// echoes datagrams on the context they arrive on.
func startBindServer(t *testing.T) (*net.TCPAddr, <-chan string) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	assigns := make(chan string, 16)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)
		req, err := http.ReadRequest(reader)
		if err != nil {
			return
		}
		if req.RequestURI != "/.well-known/masque/udp/%2A/%2A/" || req.Header.Get("Upgrade") != "connect-udp" ||
			req.Header.Get("Connect-UDP-Bind") != "?1" || req.Header.Get("Proxy-Authorization") == "" {
			assigns <- "bad request"
			return
		}
		conn.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: connect-udp\r\n" +
			"Capsule-Protocol: ?1\r\nConnect-UDP-Bind: ?1\r\n\r\n"))
		for {
			capsuleType, err := quicvarint.Read(reader)
			if err != nil {
				return
			}
			length, err := quicvarint.Read(reader)
			if err != nil {
				return
			}
			body := make([]byte, length)
			if _, err = io.ReadFull(reader, body); err != nil {
				return
			}
			switch capsuleType {
			case capsuleTypeDatagram:
				conn.Write(append(appendCapsuleHeader(nil, capsuleTypeDatagram, len(body)), body...))
			case capsuleTypeCompressionAssign:
				if body[1] == bindIPVersionUncompressed {
					assigns <- "uncompressed"
				} else {
					address, _ := decodeBindAddress(body[1:])
					assigns <- address.String()
				}
				conn.Write(appendCapsuleHeader(nil, 0x2a, 0)) // unknown, skipped
				conn.Write(appendIDCapsule(nil, capsuleTypeCompressionAck, uint64(body[0])))
			}
		}
	}()
	return listener.Addr().(*net.TCPAddr), assigns
}

func TestHttpListenPacket(t *testing.T) {
	server, assigns := startBindServer(t)
	proxy, err := NewHttp(HttpOption{
		Name:     "http",
		Server:   server.IP.String(),
		Port:     server.Port,
		UserName: "user",
		Password: "pass",
		UDP:      true,
	})
	if err != nil {
		t.Fatal(err)
	}
	target := netip.MustParseAddrPort("127.0.0.1:9")
	pc, err := proxy.ListenPacketContext(context.Background(), &C.Metadata{
		NetWork: C.UDP,
		DstIP:   target.Addr(),
		DstPort: target.Port(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	pingPong := func(addr netip.AddrPort, payload string) {
		if _, err := pc.WriteTo([]byte(payload), net.UDPAddrFromAddrPort(addr)); err != nil {
			t.Fatal(err)
		}
		pc.SetReadDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 64)
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			t.Fatal(err)
		}
		if string(buf[:n]) != payload || from.String() != addr.String() {
			t.Fatalf("got %q from %v, want %q from %v", buf[:n], from, payload, addr)
		}
	}
	expectAssign := func(want string) {
		if got := <-assigns; got != want {
			t.Fatalf("got assign %q, want %q", got, want)
		}
	}
	pingPong(target, "first")
	expectAssign("uncompressed")
	expectAssign(target.String())
	pingPong(target, "second")
	other := netip.MustParseAddrPort("[2001:db8::1]:53")
	pingPong(other, "ipv6")
	expectAssign(other.String())
}
