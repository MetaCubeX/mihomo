package naive

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/ca"
	C "github.com/metacubex/mihomo/constant"
	LC "github.com/metacubex/mihomo/listener/config"
	"github.com/metacubex/mihomo/listener/sing"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
	"github.com/metacubex/tls"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type testTunnel struct {
	C.Tunnel
	handle func(net.Conn, *C.Metadata)
}

func (t testTunnel) HandleTCPConn(c net.Conn, m *C.Metadata) {
	t.handle(c, m)
}

func testConfig() LC.NaiveServer {
	return LC.NaiveServer{
		Listen: "192.0.2.1:0",
		Users:  map[string]string{"alice": "pass:word"},
	}
}

// pipeListener supplies one in-memory connection to the HTTP server.
type pipeListener struct {
	pending chan net.Conn
	once    sync.Once
	udpAddr string
}

func (l *pipeListener) Listen(context.Context, string, string) (net.Listener, error) {
	return l, nil
}

func (l *pipeListener) ListenPacket(_ context.Context, _, addr string) (net.PacketConn, error) {
	l.udpAddr = addr
	return nil, errors.New("UDP unavailable")
}

func (l *pipeListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 8443}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	c, ok := <-l.pending
	if !ok {
		return nil, net.ErrClosed
	}
	return c, nil
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.pending) })
	return nil
}

func startPipe(t *testing.T, cfg LC.NaiveServer, tunnel C.Tunnel) (*Listener, net.Conn) {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })
	require.NoError(t, client.SetDeadline(time.Now().Add(5*time.Second)))
	lc := &pipeListener{pending: make(chan net.Conn, 1)}
	lc.pending <- server
	l, err := New(cfg, lc, tunnel)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, l.Close()) })
	return l, client
}

func TestNaiveInvalidConfig(t *testing.T) {
	for name, change := range map[string]func(*LC.NaiveServer){
		"no users":            func(c *LC.NaiveServer) { c.Users = nil },
		"empty username":      func(c *LC.NaiveServer) { c.Users[""] = "secret" },
		"colon in username":   func(c *LC.NaiveServer) { c.Users["a:b"] = "secret" },
		"unsupported network": func(c *LC.NaiveServer) { c.Network = []string{"tcp", "bad"} },
		"QUIC without TLS":    func(c *LC.NaiveServer) { c.Network = []string{"udp"} },
		"incomplete key pair": func(c *LC.NaiveServer) { c.Certificate = "server.crt" },
		"ECH without TLS":     func(c *LC.NaiveServer) { c.EchKey = "ech.pem" },
		"mTLS without TLS":    func(c *LC.NaiveServer) { c.ClientAuthCert = "client.crt" },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := testConfig()
			change(&cfg)
			l, err := New(cfg, nil, nil)
			require.Error(t, err)
			require.Nil(t, l)
		})
	}
}

func TestNaiveBindRollback(t *testing.T) {
	lc := &pipeListener{pending: make(chan net.Conn)}
	_, _, err := listenTCPAndUDP(lc, testConfig().Listen)
	require.ErrorContains(t, err, "UDP unavailable")
	require.Equal(t, lc.Addr().String(), lc.udpAddr)
	select {
	case _, ok := <-lc.pending:
		require.False(t, ok)
	default:
		t.Fatal("TCP listener still open after UDP failure")
	}
}

func TestNaiveRequireClientCertificate(t *testing.T) {
	cfg := testConfig()
	var err error
	cfg.Certificate, cfg.PrivateKey, _, err = ca.NewRandomTLSKeyPair(ca.KeyPairTypeP256)
	require.NoError(t, err)
	cfg.ClientAuthCert = cfg.Certificate
	_, c := startPipe(t, cfg, nil)
	// TLS 1.2 reports the rejection during the handshake.
	client := tls.Client(c, &tls.Config{MaxVersion: tls.VersionTLS12, InsecureSkipVerify: true})
	require.ErrorContains(t, client.Handshake(), "remote error: tls:")
}

func basicAuth(credentials string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(credentials))
}

func TestNaiveConnectHeaders(t *testing.T) {
	l := &Listener{config: testConfig()}
	auth := basicAuth("alice:pass:word")
	for _, tc := range []struct {
		name   string
		change func(*http.Request)
		status int
	}{
		{"origin credentials", func(r *http.Request) { r.Header = http.Header{"Authorization": {auth}} }, 407},
		{"bad password", func(r *http.Request) { r.Header.Set("Proxy-Authorization", basicAuth("alice:wrong")) }, 407},
		{"malformed credentials", func(r *http.Request) { r.Header.Set("Proxy-Authorization", "Basic !") }, 407},
		{"duplicate credentials", func(r *http.Request) { r.Header.Add("Proxy-Authorization", auth) }, 407},
		{"unsupported padding", func(r *http.Request) { r.Header.Set("Padding-Type-Request", "7") }, 400},
		{"invalid port", func(r *http.Request) { r.Host = "target.example:65536" }, 400},
		{"empty host", func(r *http.Request) { r.Host = ":443" }, 400},
		{"bracketed hostname", func(r *http.Request) { r.Host = "[target.example]:443" }, 400},
		{"path in authority", func(r *http.Request) { r.Host = "target.example/path:443" }, 400},
		{"query", func(r *http.Request) { r.URL.ForceQuery = true }, 400},
		{"request body", func(r *http.Request) { r.ContentLength = 1 }, 400},
		{"chunked", func(r *http.Request) { r.ContentLength = -1; r.TransferEncoding = []string{"chunked"} }, 400},
		{"preamble", func(r *http.Request) { r.Host = "preamble:0" }, 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodConnect, "target.example:443", nil)
			req.Header.Set("Proxy-Authorization", auth)
			req.Header.Set("Padding", "legacy")
			tc.change(req)
			w := httptest.NewRecorder()
			l.ServeHTTP(w, req)
			require.Equal(t, tc.status, w.Code)
			if tc.status == 407 {
				require.Contains(t, w.Header().Get("Proxy-Authenticate"), "Basic")
			}
			if tc.status != 200 {
				require.Empty(t, w.Header().Get("Padding"))
				require.Empty(t, w.Header().Get("Padding-Type-Reply"))
			}
		})
	}
}

func TestNaiveHTTP1EarlyData(t *testing.T) {
	received := make(chan string, 1)
	l, c := startPipe(t, testConfig(), testTunnel{handle: func(c net.Conn, m *C.Metadata) {
		assert.Equal(t, "alice", m.InUser)
		assert.Equal(t, "[2001:db8::1]:8443", m.RemoteAddress())
		data, _ := io.ReadAll(c)
		received <- string(data)
	}})
	// The request and the first padded frame arrive in one write.
	_, err := io.WriteString(c, "CONNECT [2001:db8::1]:8443 HTTP/1.1\r\nHost: [2001:db8::1]:8443\r\n"+
		"Proxy-Authorization: "+basicAuth("alice:pass:word")+"\r\nPadding: legacy\r\n\r\n\x00\x04\x02ping\x00\x00")
	require.NoError(t, err)
	res, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, res.StatusCode)
	require.NotEmpty(t, res.Header.Get("Padding"))
	require.NoError(t, l.Close())
	select {
	case data := <-received:
		require.Equal(t, "ping", data)
	case <-time.After(3 * time.Second):
		t.Fatal("listener close left a hijacked tunnel open")
	}
}

func TestNaiveConnectStream(t *testing.T) {
	body, upload := io.Pipe()
	defer upload.Close()
	req := httptest.NewRequest(http.MethodConnect, "target_1.example.:443", body)
	req.ProtoMajor = 2
	req.Header.Set("Proxy-Authorization", basicAuth("alice:pass:word"))
	req.Header.Set("Padding-Type-Request", "0, 1")
	w := httptest.NewRecorder()
	var stream net.Conn
	l := &Listener{config: testConfig(), handler: &sing.ListenerHandler{}}
	l.handler.Tunnel = testTunnel{handle: func(c net.Conn, m *C.Metadata) {
		stream = c
		require.True(t, w.Flushed)
		require.Equal(t, "target_1.example:443", m.RemoteAddress())
		require.Equal(t, req.RemoteAddr, m.SourceAddress())
		// Timing out the tunnel's initial peek must not end the stream.
		require.NoError(t, c.SetReadDeadline(time.Now()))
		_, err := c.Read(make([]byte, 1))
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
		require.NoError(t, c.SetReadDeadline(time.Time{}))
		require.NoError(t, upload.Close())
		_, err = c.Read(make([]byte, 1))
		require.ErrorIs(t, err, io.EOF)
		_, err = io.WriteString(c, "bye")
		require.NoError(t, err)
	}}
	l.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)
	require.Equal(t, "0", w.Header().Get("Padding-Type-Reply"))
	require.Equal(t, "bye", w.Body.String())
	require.ErrorIs(t, stream.SetWriteDeadline(time.Now()), net.ErrClosed)
}
