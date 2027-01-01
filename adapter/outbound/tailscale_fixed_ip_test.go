//go:build with_gvisor && !no_tailscale

package outbound

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/tailscale/ipn"
	"github.com/metacubex/tailscale/ipn/ipnstate"
	"github.com/metacubex/tailscale/tailcfg"
	"github.com/metacubex/tailscale/types/key"
)

var testExitIP = netip.MustParseAddr("100.64.0.42")

type fakeFixedIPClient struct {
	statuses []*ipnstate.Status
	edits    int
	reject   bool
	fail     error
}

func (f *fakeFixedIPClient) Status(ctx context.Context) (*ipnstate.Status, error) {
	if len(f.statuses) == 0 {
		return nil, io.ErrUnexpectedEOF
	}
	s := f.statuses[0]
	f.statuses = f.statuses[1:]
	return s, ctx.Err()
}

func (f *fakeFixedIPClient) EditPrefs(ctx context.Context, mp *ipn.MaskedPrefs) (*ipn.Prefs, error) {
	f.edits++
	if mp.ExitNodeID != "target" || !mp.ExitNodeIDSet || !mp.ExitNodeIPSet || mp.ExitNodeIP.IsValid() || !mp.ExitNodeAllowLANAccessSet || mp.ExitNodeAllowLANAccess {
		return nil, errors.New("unexpected preference mask")
	}
	if f.fail != nil {
		return nil, f.fail
	}
	if f.reject {
		return &ipn.Prefs{ExitNodeID: "other"}, nil
	}
	return &mp.Prefs, ctx.Err()
}

func testExitStatus(id tailcfg.StableNodeID, ip netip.Addr, routes, selected bool) *ipnstate.Status {
	return &ipnstate.Status{BackendState: "Running", Peer: map[key.NodePublic]*ipnstate.PeerStatus{
		{}: {ID: id, InNetworkMap: true, TailscaleIPs: []netip.Addr{ip}, ExitNodeOption: routes, ExitNode: selected},
	}}
}

func testExitOutbound(ctx context.Context) *Tailscale {
	return &Tailscale{ctx: ctx, backendInitCh: make(chan struct{}), option: TailscaleOption{ExitNodeAllowLANAccess: new(bool)}}
}

func TestTailscaleFixedIPExitStartup(t *testing.T) {
	running, starting := ipn.Running, ipn.Starting
	start := ipn.Notify{State: &starting}
	run := ipn.Notify{State: &running}
	change := ipn.Notify{PeersChanged: []*tailcfg.Node{{}}}
	missing := &ipnstate.Status{BackendState: "Running"}
	other := testExitStatus("other", testExitIP.Next(), true, true)
	pending := testExitStatus("target", testExitIP, false, false)
	ready := testExitStatus("target", testExitIP, true, false)
	selected := testExitStatus("target", testExitIP, true, true)
	replaced := testExitStatus("other", testExitIP, true, true)
	local := &ipnstate.Status{BackendState: "Running", TailscaleIPs: []netip.Addr{testExitIP}}
	for _, tc := range []struct {
		name     string
		events   []ipn.Notify
		statuses []*ipnstate.Status
		edits    int
		success  bool
	}{
		{"immediate", []ipn.Notify{run}, []*ipnstate.Status{ready, selected}, 1, true},
		{"late_peer_and_routes", []ipn.Notify{start, change, run, change, change, change}, []*ipnstate.Status{missing, other, pending, ready, selected}, 1, true},
		{"duplicate_and_delayed_confirmation", []ipn.Notify{run, run, change}, []*ipnstate.Status{ready, ready, ready, selected}, 1, true},
		{"never_offered", []ipn.Notify{run, change}, []*ipnstate.Status{missing, pending}, 0, false},
		{"wrong_selection", []ipn.Notify{run}, []*ipnstate.Status{ready, other}, 1, false},
		{"changed_identity", []ipn.Notify{run, change}, []*ipnstate.Status{ready, missing, replaced}, 1, false},
		{"local", []ipn.Notify{run}, []*ipnstate.Status{local}, 0, false},
		{"rejected", []ipn.Notify{run}, []*ipnstate.Status{ready}, 1, false},
		{"edit_error", []ipn.Notify{run}, []*ipnstate.Status{ready}, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeFixedIPClient{statuses: tc.statuses, reject: tc.name == "rejected"}
			if tc.name == "edit_error" {
				f.fail = errors.New("permission denied")
			}
			a := testExitOutbound(context.Background())
			i := 0
			err := a.waitFixedIP(f, testExitIP, func() (ipn.Notify, error) {
				if i == len(tc.events) {
					return ipn.Notify{}, io.EOF
				}
				n := tc.events[i]
				i++
				return n, nil
			})
			if (err == nil) != tc.success || f.edits != tc.edits || len(f.statuses) != 0 || i != len(tc.events) || (f.fail != nil && !errors.Is(err, f.fail)) {
				t.Fatalf("result %v, edits %d, unread %d, events %d", err, f.edits, len(f.statuses), i)
			}
		})
	}
}

func TestTailscaleFixedIPExitOriginalSelection(t *testing.T) {
	var prefs ipn.Prefs
	st := &ipnstate.Status{BackendState: "Running"}
	if err := prefs.SetExitNodeIP(testExitIP.String(), st); err == nil || !strings.Contains(err.Error(), "no node found in netmap") {
		t.Fatalf("expected original startup failure, got %v", err)
	}
	if err := prefs.SetExitNodeIP(testExitIP.String(), testExitStatus("target", testExitIP, false, false)); err == nil {
		t.Fatal("accepted a peer with no exit routes")
	}
	if err := prefs.SetExitNodeIP(testExitIP.String(), testExitStatus("target", testExitIP, true, false)); err != nil {
		t.Fatal(err)
	}
}

func TestTailscaleFixedIPExitGate(t *testing.T) {
	for _, shutdown := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		a := testExitOutbound(ctx)
		events := make(chan ipn.Notify, 2)
		done := make(chan struct{})
		f := &fakeFixedIPClient{statuses: []*ipnstate.Status{{BackendState: "Running"}, testExitStatus("target", testExitIP, true, false), testExitStatus("target", testExitIP, true, true)}}
		go func() {
			defer close(done)
			a.setBackendInitialized(a.waitFixedIP(f, testExitIP, func() (ipn.Notify, error) {
				select {
				case n := <-events:
					return n, nil
				case <-ctx.Done():
					return ipn.Notify{}, ctx.Err()
				}
			}))
		}()
		state := ipn.Running
		events <- ipn.Notify{State: &state}
		early, stop := context.WithTimeout(context.Background(), 5*time.Millisecond)
		err := a.waitBackendInitialized(early)
		stop()
		if !errors.Is(err, context.DeadlineExceeded) {
			cancel()
			t.Fatalf("early request: %v", err)
		}
		if shutdown {
			cancel()
		} else {
			events <- ipn.Notify{PeersChanged: []*tailcfg.Node{{}}}
		}
		select {
		case <-done:
		case <-time.After(time.Second):
			cancel()
			t.Fatal("watcher did not exit")
		}
		err = a.waitBackendInitialized(context.Background())
		cancel()
		if shutdown && (!errors.Is(err, context.Canceled) || f.edits != 0) || !shutdown && (err != nil || f.edits != 1) {
			t.Fatalf("shutdown=%v err=%v edits=%d", shutdown, err, f.edits)
		}
	}
}
