package dialer

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"testing"

	D "github.com/miekg/dns"

	"github.com/metacubex/mihomo/component/resolver"
)

type fallbackTestResolver struct {
	mu        sync.Mutex
	lookupIPs []netip.Addr
	lookupV4s []netip.Addr
	v4Err     error
	v4Calls   int
	ipCalls   int
}

func (r *fallbackTestResolver) LookupIP(context.Context, string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ipCalls++
	return append([]netip.Addr(nil), r.lookupIPs...), nil
}

func (r *fallbackTestResolver) LookupIPv4(context.Context, string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.v4Calls++
	if r.v4Err != nil {
		return nil, r.v4Err
	}
	return append([]netip.Addr(nil), r.lookupV4s...), nil
}

func (r *fallbackTestResolver) LookupIPv6(context.Context, string) ([]netip.Addr, error) {
	return nil, resolver.ErrIPv6Disabled
}

func (r *fallbackTestResolver) ResolveECH(context.Context, string) ([]byte, error) {
	return nil, errors.New("not implemented")
}

func (r *fallbackTestResolver) ExchangeContext(context.Context, *D.Msg) (*D.Msg, error) {
	return nil, errors.New("not implemented")
}

func (r *fallbackTestResolver) Invalid() bool    { return true }
func (r *fallbackTestResolver) ClearCache()      {}
func (r *fallbackTestResolver) ResetConnection() {}

type fallbackTestNetDialer struct {
	mu       sync.Mutex
	attempts []string
	failV6   error
	failV4   error
}

func (d *fallbackTestNetDialer) DialContext(_ context.Context, network, address string) (net.Conn, error) {
	d.mu.Lock()
	d.attempts = append(d.attempts, address)
	d.mu.Unlock()
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return nil, err
	}
	if ip.Unmap().Is6() {
		if d.failV6 != nil {
			return nil, &net.OpError{Op: "dial", Net: network, Err: d.failV6}
		}
		return nil, errors.New("unexpected IPv6 dial")
	}
	if d.failV4 != nil {
		return nil, &net.OpError{Op: "dial", Net: network, Err: d.failV4}
	}
	c, _ := net.Pipe()
	return c, nil
}

func (d *fallbackTestNetDialer) attemptList() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.attempts...)
}

func enableIPv6Resolution(t *testing.T) {
	t.Helper()
	old := resolver.DisableIPv6
	resolver.DisableIPv6 = false
	t.Cleanup(func() { resolver.DisableIPv6 = old })
}

func TestDialContextFallsBackToIPv4WhenIPv6Unreachable(t *testing.T) {
	enableIPv6Resolution(t)
	r := &fallbackTestResolver{
		lookupIPs: []netip.Addr{netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2")},
		lookupV4s: []netip.Addr{netip.MustParseAddr("127.0.0.1")},
	}
	d := &fallbackTestNetDialer{failV6: syscall.EHOSTUNREACH}
	conn, err := DialContext(context.Background(), "tcp", "ipv6-only-fallback-test.invalid:443", WithResolver(r), WithNetDialer(d))
	if err != nil {
		t.Fatalf("expected IPv4 fallback to succeed, got error: %v", err)
	}
	if conn == nil {
		t.Fatal("expected a connection")
	}
	_ = conn.Close()
	if r.v4Calls != 1 {
		t.Fatalf("expected one IPv4 lookup, got %d", r.v4Calls)
	}
	attempts := d.attemptList()
	if len(attempts) == 0 || attempts[len(attempts)-1] != "127.0.0.1:443" {
		t.Fatalf("expected final dial to 127.0.0.1:443, got %v", attempts)
	}
	gotV6 := false
	for _, a := range attempts {
		if strings.HasPrefix(a, "[2001:db8::1]:") {
			gotV6 = true
		}
	}
	if !gotV6 {
		t.Fatalf("expected IPv6 dial first, got %v", attempts)
	}
}

func TestDialContextFallsBackOnNetworkUnreachable(t *testing.T) {
	enableIPv6Resolution(t)
	r := &fallbackTestResolver{
		lookupIPs: []netip.Addr{netip.MustParseAddr("2001:db8::1")},
		lookupV4s: []netip.Addr{netip.MustParseAddr("127.0.0.1")},
	}
	d := &fallbackTestNetDialer{failV6: syscall.ENETUNREACH}
	conn, err := DialContext(context.Background(), "tcp", "ipv6-only-fallback-test.invalid:443", WithResolver(r), WithNetDialer(d))
	if err != nil {
		t.Fatalf("expected IPv4 fallback to succeed, got error: %v", err)
	}
	_ = conn.Close()
	if r.v4Calls != 1 {
		t.Fatalf("expected one IPv4 lookup, got %d", r.v4Calls)
	}
}

func TestDialContextFallbackFailureKeepsError(t *testing.T) {
	enableIPv6Resolution(t)
	r := &fallbackTestResolver{
		lookupIPs: []netip.Addr{netip.MustParseAddr("2001:db8::1")},
		v4Err:     resolver.ErrIPNotFound,
	}
	d := &fallbackTestNetDialer{failV6: syscall.EHOSTUNREACH}
	_, err := DialContext(context.Background(), "tcp", "ipv6-only-fallback-test.invalid:443", WithResolver(r), WithNetDialer(d))
	if err == nil {
		t.Fatal("expected an error")
	}
	if !errors.Is(err, syscall.EHOSTUNREACH) {
		t.Fatalf("expected original unreachable error, got: %v", err)
	}
	if r.v4Calls != 1 {
		t.Fatalf("expected one IPv4 lookup attempt, got %d", r.v4Calls)
	}
}

func TestDialContextNoFallbackWhenIPv4AlreadyTried(t *testing.T) {
	enableIPv6Resolution(t)
	r := &fallbackTestResolver{
		lookupIPs: []netip.Addr{netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("127.0.0.1")},
		lookupV4s: []netip.Addr{netip.MustParseAddr("127.0.0.1")},
	}
	d := &fallbackTestNetDialer{failV6: syscall.EHOSTUNREACH, failV4: syscall.EHOSTUNREACH}
	_, err := DialContext(context.Background(), "tcp", "dual-stack-fallback-test.invalid:443", WithResolver(r), WithNetDialer(d))
	if err == nil {
		t.Fatal("expected an error")
	}
	if r.v4Calls != 0 {
		t.Fatalf("expected no extra IPv4 lookup, got %d", r.v4Calls)
	}
}

func TestDialContextNoFallbackForIPv6Literal(t *testing.T) {
	enableIPv6Resolution(t)
	r := &fallbackTestResolver{
		lookupIPs: []netip.Addr{netip.MustParseAddr("2001:db8::1")},
		lookupV4s: []netip.Addr{netip.MustParseAddr("127.0.0.1")},
	}
	d := &fallbackTestNetDialer{failV6: syscall.EHOSTUNREACH}
	_, err := DialContext(context.Background(), "tcp", "[2001:db8::1]:443", WithResolver(r), WithNetDialer(d))
	if err == nil {
		t.Fatal("expected an error for IPv6 literal")
	}
	if r.v4Calls != 0 {
		t.Fatalf("expected no IPv4 lookup for IPv6 literal, got %d", r.v4Calls)
	}
}

func TestDialContextNoFallbackOnNonUnreachableError(t *testing.T) {
	enableIPv6Resolution(t)
	r := &fallbackTestResolver{
		lookupIPs: []netip.Addr{netip.MustParseAddr("2001:db8::1")},
		lookupV4s: []netip.Addr{netip.MustParseAddr("127.0.0.1")},
	}
	d := &fallbackTestNetDialer{failV6: syscall.ECONNREFUSED}
	_, err := DialContext(context.Background(), "tcp", "ipv6-only-fallback-test.invalid:443", WithResolver(r), WithNetDialer(d))
	if err == nil {
		t.Fatal("expected an error")
	}
	if r.v4Calls != 0 {
		t.Fatalf("expected no IPv4 fallback on connection refused, got %d queries", r.v4Calls)
	}
}
