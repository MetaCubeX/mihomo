package tunnel

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/metacubex/mihomo/transport/tuic/types"
	"github.com/metacubex/quic-go"
	tls "github.com/metacubex/tls"
)

// TestHalfCloseKeepsTUICQUICSession exercises the stream adapter shared by
// TUIC v4/v5, but does not perform the TUIC protocol handshake. It checks that
// closing an idle logical stream does not close its underlying QUIC session.
func TestHalfCloseKeepsTUICQUICSession(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), DNSNames: []string{"localhost"}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	serverTLS := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, NextProtos: []string{"halfclose-test"}, MinVersion: tls.VersionTLS13}
	clientTLS := &tls.Config{InsecureSkipVerify: true, NextProtos: serverTLS.NextProtos, MinVersion: tls.VersionTLS13} // test-only loopback certificate
	listener, err := quic.ListenAddr("127.0.0.1:0", serverTLS, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	client, err := quic.DialAddr(ctx, listener.Addr().String(), clientTLS, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseWithError(0, "")
	server, err := listener.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer server.CloseWithError(0, "")

	openStream := func() (*quic.Stream, *quic.Stream) {
		t.Helper()
		send, err := client.OpenStreamSync(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := send.Write([]byte{1}); err != nil {
			t.Fatal(err)
		}
		recv, err := server.AcceptStream(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := recv.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		var marker [1]byte
		if _, err := io.ReadFull(recv, marker[:]); err != nil || marker[0] != 1 {
			t.Fatalf("read QUIC stream marker: %v, %v", marker, err)
		}
		return send, recv
	}
	firstClient, firstServer := openStream()
	secondClient, secondServer := openStream()
	defer secondClient.Close()
	defer secondServer.Close()

	localListener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer localListener.Close()
	localClient, err := net.DialTimeout("tcp4", localListener.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer localClient.Close()
	localRelay, err := localListener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer localRelay.Close()

	oldClient, oldServer := TCPHalfCloseTimeout()
	SetTCPHalfCloseTimeout(0, time.Second)
	defer SetTCPHalfCloseTimeout(oldClient, oldServer)
	done := make(chan struct{})
	go func() {
		defer close(done)
		handleSocket(localRelay, types.NewQuicStreamConn(firstClient, client.LocalAddr(), client.RemoteAddr(), nil))
	}()
	closedAt := time.Now()
	if err := firstServer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := localClient.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	if n, err := localClient.Read(b[:]); n != 0 || err != io.EOF {
		t.Fatalf("waiting for relay EOF: n=%d err=%v", n, err)
	}
	select {
	case <-done:
		if elapsed := time.Since(closedAt); elapsed < 750*time.Millisecond {
			t.Fatalf("relay exited before the configured idle timeout: %v", elapsed)
		}
	case <-ctx.Done():
		t.Fatal("half-closed relay did not exit")
	}
	if _, err := secondClient.Write([]byte{42}); err != nil {
		t.Fatalf("sibling stream write after timeout: %v", err)
	}
	if _, err := io.ReadFull(secondServer, b[:]); err != nil || b[0] != 42 {
		t.Fatalf("sibling stream read after timeout: %d, %v", b[0], err)
	}
	thirdClient, thirdServer := openStream()
	defer thirdClient.Close()
	defer thirdServer.Close()
}
