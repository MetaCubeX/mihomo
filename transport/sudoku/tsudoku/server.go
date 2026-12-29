package tsudoku

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/url"
	"strings"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/transport/socks5"
	"github.com/metacubex/mihomo/transport/sudoku/tsudoku/mux"
	"github.com/metacubex/mihomo/transport/sudoku/tsudoku/session"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httputil"
)

// Server accepts sessions and hands their streams to the handlers.
type Server struct {
	hs    *session.Server
	users map[session.UID]string // names of the users, by UID

	// HandleTCP serves a connection to addr; user names the client.
	HandleTCP func(conn net.Conn, addr socks5.Addr, user string)
	// HandleUDP serves an association until it fails; user names the
	// client.
	HandleUDP func(d Datagrams, user string)
	// Fallback connects to the service that connections failing the
	// handshake are relayed to, raw; nil closes them.
	Fallback func() (net.Conn, error)

	web *conns // HTTP connections, when served
}

// User is a client's credential and, for logs and rules, its name.
type User struct {
	Credential string
	Name       string // default: the UID in hex
}

// NewServer returns a server with the private key and the users it admits.
func NewServer(privateKey string, users []User, paddingRate float64) (*Server, error) {
	creds := make([]string, len(users))
	names := make(map[session.UID]string, len(users))
	for i, u := range users {
		uid, err := session.CredentialUID(u.Credential)
		if err != nil {
			return nil, err
		}
		creds[i] = u.Credential
		names[uid] = u.Name
		if u.Name == "" {
			names[uid] = hex.EncodeToString(uid[:])
		}
	}
	hs, err := session.NewServer(privateKey, creds, paddingRate)
	if err != nil {
		return nil, err
	}
	return &Server{hs: hs, users: names}, nil
}

// ServeWeb serves HTTP connections that fail the handshake with h, as a web
// server on the same port would: this is how httpht arrives.
func (s *Server) ServeWeb(h http.Handler) {
	s.web = newConns()
	go (&http.Server{Handler: h, IdleTimeout: 2 * time.Minute, ErrorLog: quiet}).Serve(s.web)
}

// Close stops serving HTTP connections.
func (s *Server) Close() error {
	if s.web != nil {
		s.web.Close()
	}
	return nil
}

// Serve accepts connections on ln until ln fails.
func (s *Server) Serve(ln net.Listener) error {
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go s.ServeConn(c)
	}
}

// ServeConn serves the session on c, or hands c to the fallback.
func (s *Server) ServeConn(c net.Conn) {
	p := &probe{Conn: c, start: time.Now()}
	sc, uid, err := s.hs.Handshake(p)
	if err != nil {
		if s.web != nil && isHTTP(p.sent) {
			c.SetReadDeadline(time.Time{})
			s.web.send(&replayed{c, io.MultiReader(bytes.NewReader(p.sent), c)})
			return
		}
		s.fallback(c, p.sent)
		return
	}
	p.pass()
	user := s.users[uid]
	sess := mux.Server(sc)
	for {
		st, err := sess.Accept()
		if err != nil {
			return
		}
		go s.serveStream(st, user)
	}
}

func (s *Server) serveStream(st *mux.Stream, user string) {
	switch st.Kind() {
	case mux.KindStream:
		a := socks5.SplitAddr(st.Addr())
		if a == nil || len(a) != len(st.Addr()) {
			st.Close()
			return
		}
		s.HandleTCP(st, a, user)
	case mux.KindDatagram:
		s.HandleUDP(st, user)
	default: // exposes, or a kind from a later version
		st.Close()
	}
}

// fallback replays what c sent to the fallback and relays the rest.
func (s *Server) fallback(c net.Conn, sent []byte) {
	if s.Fallback == nil {
		c.Close()
		return
	}
	t, err := s.Fallback()
	if err != nil {
		c.Close()
		return
	}
	c.SetReadDeadline(time.Time{})
	if _, err := t.Write(sent); err != nil {
		c.Close()
		t.Close()
		return
	}
	N.Relay(c, t)
}

var errFallback = errors.New("sudoku: fallback must be host:port or an http(s) URL")

// FallbackHandler returns a reverse proxy to fallback, host:port or an
// http(s) URL, for HTTP requests that are not httpht's: https if the port
// is 443. dial connects to the fallback's host:port.
func FallbackHandler(fallback string, dial func() (net.Conn, error)) (http.Handler, error) {
	u, err := fallbackURL(fallback)
	if err != nil {
		return nil, err
	}
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil
	t.DialContext = func(_ context.Context, _, _ string) (net.Conn, error) { return dial() }
	return &httputil.ReverseProxy{
		Rewrite:   func(r *httputil.ProxyRequest) { r.SetURL(u) },
		Transport: t,
		ErrorLog:  quiet,
	}, nil
}

// FallbackAddress returns the host:port of fallback, host:port or an
// http(s) URL.
func FallbackAddress(fallback string) (string, error) {
	u, err := fallbackURL(fallback)
	if err != nil {
		return "", err
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	return net.JoinHostPort(u.Hostname(), port), nil
}

func fallbackURL(s string) (*url.URL, error) {
	if !strings.Contains(s, "://") {
		host, port, err := net.SplitHostPort(s)
		if err != nil || host == "" {
			return nil, errFallback
		}
		u := &url.URL{Scheme: "http", Host: s}
		switch port {
		case "443":
			u.Scheme = "https"
			fallthrough
		case "80":
			u.Host = strings.TrimSuffix(s, ":"+port) // as browsers send Host
		}
		return u, nil
	}
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, errFallback
	}
	return u, nil
}
