package tsubasa

import (
	"time"

	"golang.org/x/exp/slices"
)

const (
	minFlowPackets   = 8
	youngFlowPackets = 64
	longFlowPackets  = 800
	flowSampleCount  = 5
	siteTrialTime    = 10 * time.Second
)

// A limit is a property of the route. A name that gets past that limit
// on one UDP port may still stop at it on another.
type flowHistory struct {
	last    time.Time
	samples []uint16
	sites   map[flowSite]siteResult
}

type flowSite struct {
	port uint16
	name string
}

type siteResult struct {
	passed            bool
	retry, odd, tried time.Time
}

type flowChoice struct {
	route ipRoute
	flowSite
	started time.Time
	credit  uint16
	trial   uint64 // delivery past this point confirms a usable name
	explore bool
}

// Use the lower median. Two similar observations establish a limit,
// while one early failure can justify preparing a replacement.
func (h *flowHistory) estimate(now time.Time) (uint16, bool) {
	if h == nil || len(h.samples) == 0 || now.Sub(h.last) > siteBan {
		return 0, false
	}
	var values [flowSampleCount]uint16
	sample := values[:copy(values[:], h.samples)]
	slices.Sort(sample)
	n := sample[(len(sample)-1)/2]
	agree := 0
	for _, k := range sample {
		if int(k)*2 > int(n) && int(k) < 2*int(n) {
			agree++
		}
	}
	return n, agree >= 2
}

func (c *lookCache) recordFlow(f flowChoice, delivered uint64, passed bool, now time.Time) {
	if !f.route.server.IsValid() || f.name == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	h := c.flows[f.route]
	if h == nil {
		if c.flows == nil || len(c.flows) >= maxCachedServers {
			c.flows = make(map[ipRoute]*flowHistory)
		}
		h = &flowHistory{sites: make(map[flowSite]siteResult)}
		c.flows[f.route] = h
	}
	limit, known := h.estimate(now)
	if limit == 0 {
		h.samples = nil
	}
	if passed {
		if !known {
			h.samples = nil
		}
		h.sites[f.flowSite] = siteResult{passed: true}
		return
	}
	// Failures of connections already open at the last outage are not
	// independent observations. A much later failure says nothing either.
	if h.last.After(f.started) || known && delivered >= 2*uint64(limit) {
		return
	}
	h.last = now
	constrained := f.credit > trialCredit && f.trial == 0
	early := known && delivered < 2*flowShare(limit)
	if delivered != 0 && (!early || constrained) {
		if len(h.samples) == flowSampleCount {
			h.samples = h.samples[:copy(h.samples, h.samples[1:])]
		}
		h.samples = append(h.samples, uint16(min(delivered, uint64(maxPacketSize))))
	}
	if constrained || delivered >= longFlowPackets {
		return
	}
	v := h.sites[f.flowSite]
	v.tried = time.Time{}
	switch {
	case (early || v.passed) && v.odd.IsZero():
		v.odd = now // give an unusually short flow another try
	case early:
		v.passed = false
		v.retry = now.Add(min(siteBan, now.Sub(v.odd)))
	default:
		v = siteResult{retry: now.Add(siteBan)}
	}
	h.sites[f.flowSite] = v
}

func (c *clientPeer) chooseFlow(conn dialedSocket, site siteChoice, scout bool, previous, avoid string) flowChoice {
	at := addrPort(conn.remote)
	f := flowChoice{
		route:    ipRoute{server: at.Addr(), local: addrPort(conn.LocalAddr()).Addr()},
		flowSite: flowSite{port: at.Port()},
		started:  time.Now(),
	}
	if c.config.DisableRenewFlows {
		f.name = site.name
	} else {
		c.planFlow(&f, site, scout, previous, avoid)
	}
	return f
}

// A completed handshake fixes the name. Its packet allowance can still
// change when the first report tells us how far the previous flow got.
func (c *clientPeer) planFlow(f *flowChoice, site siteChoice, scout bool, previous, avoid string) {
	now := time.Now()
	cache := &c.owner.lookCache
	cache.mu.Lock()
	defer cache.mu.Unlock()
	h := cache.flows[f.route]
	limit, known := h.estimate(now)
	names := site.names[:site.preferred]
	f.credit, f.trial, f.explore = 0, 0, false
	if limit == 0 {
		if f.name != "" {
			return
		}
		f.name = site.name
		if previous != avoid && slices.Contains(names, previous) {
			f.name = previous
		} else if f.name == avoid {
			f.name = names[(site.index+1)%len(names)]
		}
		return
	}
	var good, fresh, failed []string
	given := false
	for i, name := range site.names {
		if i == len(names) && (!known || len(good)+len(fresh) > 0) {
			break
		}
		if name == avoid && len(names) > 1 {
			continue
		}
		v := h.sites[flowSite{f.port, name}]
		switch {
		case v.passed:
			good = append(good, name)
		case now.Before(v.retry):
			failed = append(failed, name)
		default:
			given = given || slices.Contains(c.config.names, name)
			fresh = append(fresh, name)
		}
	}
	// A single short flow is enough to prepare the next one, unless a
	// name supplied by the user has yet to be tried.
	short := limit < longFlowPackets && len(good) == 0 &&
		(known || limit >= minFlowPackets && limit < youngFlowPackets && !given)
	f.explore = short && len(fresh) != 0
	if f.name == "" {
		switch {
		case len(good) > 0:
			names = good
		case f.explore && (scout || limit < minFlowPackets):
			names = fresh[:1]
			for _, name := range fresh {
				if now.Sub(h.sites[flowSite{f.port, name}].tried) > siteTrialTime {
					f.name = name
					break
				}
			}
		case short && len(failed) != 0:
			names = failed
		case len(fresh) != 0:
			names = fresh
		case len(failed) != 0:
			names = failed
		}
		if f.name == "" {
			f.name = names[site.index%len(names)]
			if slices.Contains(names, previous) {
				f.name = previous
			}
		}
	}

	check := 2 * max(uint64(limit), minFlowPackets)
	v := h.sites[f.flowSite]
	switch {
	case !known && !short || limit < longFlowPackets && v.passed:
		f.trial = check
		if limit < longFlowPackets {
			f.trial = min(check, longFlowPackets)
		}
	case limit >= longFlowPackets || !scout && limit >= minFlowPackets || now.Before(v.retry):
		f.credit = uint16(max(int(limit), trialCredit+1))
	default:
		f.trial = min(check, longFlowPackets)
		if scout {
			f.credit = trialCredit
		}
		v.tried = now
		h.sites[f.flowSite] = v
	}
}
