package nakis

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/ech"
)

func TestECHInboundAndOutbound(t *testing.T) {
	key, _ := mustKey(t)
	cert, certKey, pin := testCert(t)
	configB64, keyPEM, err := ech.GenECHConfig("cover.example")
	if err != nil {
		t.Fatal(err)
	}
	echList, err := base64.StdEncoding.DecodeString(configB64)
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg, err := BuildServerTLS(TLSServerOptions{
		Certificate: cert,
		PrivateKey:  certKey,
		ECHKey:      keyPEM,
	})
	if err != nil {
		t.Fatalf("BuildServerTLS ECH: %v", err)
	}
	echoAddr, stopEcho := startTCPEcho(t)
	defer stopEcho()
	addr := startTestServer(t, ServerConfig{Key: key, Security: "tls", TLSConfig: tlsCfg}, &testHandler{})
	cli, err := NewClient(ClientConfig{
		Server:    []string{addr},
		Key:       key,
		SNI:       "localhost",
		Pins:      []string{pin},
		ECHConfig: echList,
	})
	if err != nil {
		t.Fatalf("NewClient ECH: %v", err)
	}
	defer cli.Close()
	host, portStr, err := net.SplitHostPort(echoAddr)
	if err != nil {
		t.Fatal(err)
	}
	var port int
	if _, err := fmt.Sscan(portStr, &port); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := cli.DialTCP(ctx, host, uint16(port))
	if err != nil {
		t.Fatalf("DialTCP ECH: %v", err)
	}
	echoRoundTrip(t, conn, 64<<10)
	_ = conn.Close()
}
