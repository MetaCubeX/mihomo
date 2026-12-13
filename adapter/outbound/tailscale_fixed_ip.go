//go:build with_gvisor && !no_tailscale

package outbound

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/metacubex/tailscale/ipn"
	"github.com/metacubex/tailscale/ipn/ipnstate"
	"github.com/metacubex/tailscale/tailcfg"
)

type fixedIPClient interface {
	Status(context.Context) (*ipnstate.Status, error)
	EditPrefs(context.Context, *ipn.MaskedPrefs) (*ipn.Prefs, error)
}

// The single startup watcher owns selection. Waiting for a peer costs no
// polling and survives an individual dial timeout or a late login.
func (t *Tailscale) waitFixedIP(lc fixedIPClient, target netip.Addr, next func() (ipn.Notify, error)) error {
	running := false
	var requested tailcfg.StableNodeID
	for {
		if err := t.ctx.Err(); err != nil {
			return err
		}
		n, err := next()
		if err != nil {
			return err
		}
		if n.State != nil {
			running = *n.State == ipn.Running
		}
		if !running || (n.State == nil && n.NetMap == nil && len(n.PeersChanged) == 0 && n.Prefs == nil) {
			continue
		}
		ctx, cancel := context.WithTimeout(t.ctx, 30*time.Second)
		ready, err := t.selectFixedIP(ctx, lc, target, &requested)
		cancel()
		if err != nil {
			return err
		}
		if ready {
			return t.ctx.Err()
		}
	}
}

func fixedIPPeer(st *ipnstate.Status, target netip.Addr) (*ipnstate.PeerStatus, error) {
	if st.BackendState != "Running" {
		return nil, nil
	}
	for _, ip := range st.TailscaleIPs {
		if ip == target {
			return nil, errors.New("fixed exit is the local node")
		}
	}
	for _, p := range st.Peer {
		if !p.InNetworkMap || p.ID == "" || !p.ExitNodeOption {
			continue
		}
		for _, ip := range p.TailscaleIPs {
			if ip == target {
				return p, nil
			}
		}
	}
	return nil, nil
}

func (t *Tailscale) selectFixedIP(ctx context.Context, lc fixedIPClient, target netip.Addr, requested *tailcfg.StableNodeID) (bool, error) {
	st, err := lc.Status(ctx)
	if err != nil {
		return false, err
	}
	p, err := fixedIPPeer(st, target)
	if err != nil || p == nil {
		return false, err
	}
	if *requested != "" {
		if p.ID != *requested {
			return false, errors.New("fixed exit identity changed during initialization")
		}
		return p.ExitNode, nil
	}
	// Pin the peer observed at the configured address, clearing any stale IP.
	mp := &ipn.MaskedPrefs{ExitNodeIDSet: true, ExitNodeIPSet: true}
	mp.ExitNodeID = p.ID
	if lan := t.option.ExitNodeAllowLANAccess; lan != nil {
		mp.ExitNodeAllowLANAccessSet = true
		mp.ExitNodeAllowLANAccess = *lan
	}
	prefs, err := lc.EditPrefs(ctx, mp)
	if err != nil {
		return false, err
	}
	if prefs.ExitNodeID != p.ID {
		return false, errors.New("fixed exit selection rejected")
	}
	*requested = p.ID
	// Read back the actual selection even if EditPrefs caused no bus event.
	st, err = lc.Status(ctx)
	if err != nil {
		return false, err
	}
	selected, err := fixedIPPeer(st, target)
	return selected != nil && selected.ID == p.ID && selected.ExitNode, err
}
