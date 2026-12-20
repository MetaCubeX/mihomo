package naive

import (
	"crypto/subtle"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/metacubex/mihomo/adapter/inbound"
	"github.com/metacubex/mihomo/common/httputils"
	N "github.com/metacubex/mihomo/common/net"
	C "github.com/metacubex/mihomo/constant"

	"github.com/metacubex/http"
)

func (l *Listener) authenticate(r *http.Request) (string, bool) {
	values := r.Header.Values("Proxy-Authorization")
	if len(values) != 1 {
		return "", false
	}
	// BasicAuth reads Authorization. Keep proxy credentials separate from
	// the origin's Authorization header and authenticate each stream.
	auth := http.Request{Header: http.Header{"Authorization": values}}
	user, password, ok := auth.BasicAuth()
	if !ok {
		return "", false
	}
	expected, ok := l.config.Users[user]
	return user, ok && subtle.ConstantTimeCompare([]byte(password), []byte(expected)) == 1
}

func setTarget(m *C.Metadata, authority string) bool {
	if addr, err := netip.ParseAddrPort(authority); err == nil {
		m.DstIP, m.DstPort = addr.Addr().Unmap(), addr.Port()
		return addr.Addr().Zone() == "" && addr.Port() != 0
	}
	// Brackets are only valid for IPv6 literals, handled above.
	if strings.HasPrefix(authority, "[") || m.SetRemoteAddress(authority) != nil || m.DstPort == 0 {
		return false
	}
	m.Host = strings.TrimRight(m.Host, ".")
	// HTTP/2 and HTTP/3 pass CONNECT's :authority through without URL parsing.
	return m.Host != "" && len(m.Host) <= 253 && !strings.ContainsAny(m.Host, " \t/\\?#@")
}

func (l *Listener) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rc := http.NewResponseController(w)
	if r.ProtoMajor == 1 && r.ContentLength != 0 {
		// HTTP/1 tunnel data follows the headers directly. Do not let the
		// server wait for a request body while rejecting this request.
		w.Header().Set("Connection", "close")
		_ = rc.SetReadDeadline(time.Now())
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	// NaiveProxy fetches the proxy home page before opening a tunnel.
	// These requests do not carry credentials or select a destination.
	if r.Method != http.MethodConnect {
		http.NotFound(w, r)
		return
	}
	user, ok := l.authenticate(r)
	if !ok {
		w.Header().Set("Proxy-Authenticate", `Basic realm="Naive"`)
		w.WriteHeader(http.StatusProxyAuthRequired)
		return
	}
	if r.URL.Scheme != "" || r.URL.Path != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.User != nil ||
		len(r.TransferEncoding) != 0 || r.ContentLength > 0 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	// Without HTTP/2, the client uses a synthetic CONNECT for its preamble.
	preamble := r.ProtoMajor == 1 && r.Host == "preamble:0"
	metadata := &C.Metadata{NetWork: C.TCP, Type: C.NAIVE}
	if !preamble && !setTarget(metadata, r.Host) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	padded, ok := negotiatePadding(r.Header, w.Header())
	if !ok {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if preamble {
		w.Header().Set("Connection", "close")
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(http.StatusOK)
		return
	}

	// Flush the CONNECT response before routing. A fast-open client can
	// already have sent the first bytes along with its request headers.
	var conn net.Conn
	if r.ProtoMajor == 1 {
		header := w.Header()
		raw, rw, err := rc.Hijack()
		if err != nil {
			return
		}
		defer raw.Close()
		if !l.track(raw) {
			return
		}
		defer l.untrack(raw)
		// Write an unframed 200 and retain any buffered tunnel bytes.
		_, _ = rw.WriteString("HTTP/1.1 200 OK\r\n")
		if err := header.Write(rw); err != nil {
			return
		}
		_, _ = rw.WriteString("\r\n")
		if err := rw.Flush(); err != nil {
			return
		}
		conn = N.WarpConnWithBioReader(raw, rw.Reader)
	} else {
		w.WriteHeader(http.StatusOK)
		if err := rc.Flush(); err != nil {
			return
		}
		stream := &streamConn{ReadCloser: r.Body, writer: w, controller: rc}
		httputils.SetAddrFromRequest(&stream.NetAddr, r)
		defer stream.closeWrapper()
		// Peeking for sniffing needs a resettable read deadline. A native
		// HTTP/2 read timeout permanently ends the request body.
		conn = N.NewDeadlineConn(stream)
	}
	if padded {
		conn = &paddingConn{Conn: conn}
	}
	metadata.RawSrcAddr = conn.RemoteAddr()
	metadata.RawDstAddr = conn.LocalAddr()
	inbound.ApplyAdditions(metadata, inbound.WithSrcAddr(conn.RemoteAddr()), inbound.WithInAddr(conn.LocalAddr()))
	inbound.ApplyAdditions(metadata, l.additions...)
	metadata.InUser = user
	l.tunnel.HandleTCPConn(conn, metadata)
}

func (l *Listener) track(conn net.Conn) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.hijacked == nil {
		return false
	}
	l.hijacked[conn] = struct{}{}
	return true
}

func (l *Listener) untrack(conn net.Conn) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.hijacked, conn)
}
