package outbound

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/ssh"
)

type directTCPIPReq struct {
	DestAddr   string
	DestPort   uint32
	OriginAddr string
	OriginPort uint32
}

func startTestSSHServer(t *testing.T) (string, int, <-chan directTCPIPReq) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	reqsCh := make(chan directTCPIPReq, 16)
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go serveTestSSHConn(nc, cfg, reqsCh)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	return host, port, reqsCh
}

func serveTestSSHConn(c net.Conn, cfg *ssh.ServerConfig, reqsCh chan<- directTCPIPReq) {
	sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		_ = c.Close()
		return
	}
	defer sc.Close()
	go ssh.DiscardRequests(reqs)
	for newCh := range chans {
		if newCh.ChannelType() != "direct-tcpip" {
			_ = newCh.Reject(ssh.UnknownChannelType, "unexpected channel")
			continue
		}
		var msg directTCPIPReq
		if err := ssh.Unmarshal(newCh.ExtraData(), &msg); err != nil {
			_ = newCh.Reject(ssh.ConnectionFailed, err.Error())
			continue
		}
		reqsCh <- msg
		ch, chReqs, err := newCh.Accept()
		if err != nil {
			continue
		}
		go ssh.DiscardRequests(chReqs)
		go func() {
			var buf [1]byte
			_, _ = ch.Read(buf[:])
			_ = ch.Close()
		}()
	}
}

func TestSshDialContextDestination(t *testing.T) {
	host, port, reqsCh := startTestSSHServer(t)
	outbound, err := NewSsh(SshOption{Name: "ssh-test", Server: host, Port: port, UserName: "test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = outbound.Close() })

	cases := []struct {
		name     string
		metadata C.Metadata
		wantAddr string
		wantPort uint32
	}{
		{"DNSMapping IPv4 loopback", C.Metadata{NetWork: C.TCP, Host: "blog.example", DstIP: netip.MustParseAddr("127.0.0.1"), DstPort: 3306, DNSMode: C.DNSMapping}, "127.0.0.1", 3306},
		{"DNSMapping IPv4 public", C.Metadata{NetWork: C.TCP, Host: "blog.example", DstIP: netip.MustParseAddr("203.0.113.40"), DstPort: 5432, DNSMode: C.DNSMapping}, "203.0.113.40", 5432},
		{"DNSMapping IPv6", C.Metadata{NetWork: C.TCP, Host: "blog.example", DstIP: netip.MustParseAddr("2001:db8::1"), DstPort: 3306, DNSMode: C.DNSMapping}, "2001:db8::1", 3306},
		{"DNSMapping invalid DstIP fallback", C.Metadata{NetWork: C.TCP, Host: "blog.example", DstPort: 3306, DNSMode: C.DNSMapping}, "blog.example", 3306},
		{"DNSHosts", C.Metadata{NetWork: C.TCP, Host: "db.internal", DstIP: netip.MustParseAddr("192.0.2.10"), DstPort: 3306, DNSMode: C.DNSHosts}, "192.0.2.10", 3306},
		{"DNSNormal explicit host", C.Metadata{NetWork: C.TCP, Host: "api.example.com", DstIP: netip.MustParseAddr("203.0.113.40"), DstPort: 443, DNSMode: C.DNSNormal}, "api.example.com", 443},
		{"DNSFakeIP", C.Metadata{NetWork: C.TCP, Host: "service.example.com", DstPort: 8443, DNSMode: C.DNSFakeIP}, "service.example.com", 8443},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			meta := tc.metadata
			origHost := meta.Host
			conn, err := outbound.DialContext(ctx, &meta)
			if err != nil {
				t.Fatalf("DialContext failed: %v", err)
			}
			_ = conn.Close()
			if meta.Host != origHost {
				t.Fatalf("metadata.Host mutated: got %q, want %q", meta.Host, origHost)
			}
			select {
			case got := <-reqsCh:
				if got.DestAddr != tc.wantAddr || got.DestPort != tc.wantPort {
					t.Fatalf("direct-tcpip target = %s:%d, want %s:%d", got.DestAddr, got.DestPort, tc.wantAddr, tc.wantPort)
				}
			case <-ctx.Done():
				t.Fatal("timed out waiting for direct-tcpip request")
			}
		})
	}
}
