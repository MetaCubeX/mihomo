package tsubasa

// A new mux can reuse observations. It must start with its own queue,
// pacing clock, trials and in-flight stripes.
type learnedPaths struct {
	lanes [maxPaths]*lane
	main  *lane
}

func (a *learnedPaths) detach() {
	for _, l := range a.lanes {
		if l != nil {
			l.udpPath = nil
		}
	}
}

func (l *lane) learned() *lane {
	b := &l.burst
	return &lane{
		udpPath: l.udpPath, helper: l.helper, retry: l.retry, backoff: l.backoff,
		history: l.history, losses: l.losses, observed: l.observed,
		counted: l.counted, missing: l.missing,
		burst: burstRate{rate: b.rate, retry: b.retry, limited: b.limited, wait: b.wait, good: b.good, bad: b.bad, history: b.history, index: b.index},
	}
}

func (m *mux) remember() {
	for id, l := range m.lanes {
		if l == nil {
			continue
		}
		saved := l.learned()
		m.previous.lanes[id] = saved
		if l == m.main {
			m.previous.main = saved
		}
	}
}

func (m *mux) newLane(p *udpPath) *lane {
	previous := m.previous.lanes[p.id]
	l := &lane{}
	if previous != nil {
		*l = *previous
		if m.previous.main == previous {
			m.finishTrial()
			m.main = l
		}
	}
	l.epoch = m.epoch
	if l.udpPath != p {
		l.udpPath = p
		l.history = delayHistory{}
		l.counted, l.missing, l.observed = p.tx.counted, p.tx.missing, p.tx.unforced
		if l.losses.samples == 0 && p.tx.all.sent >= knownSamples && p.tx.all.loss() > 0 {
			l.losses.rate, l.losses.samples = p.tx.all.loss(), lossHint
		}
		if r := p.tx.rate.resume; r != nil && l.losses.samples == 0 {
			if loss := max(r.hint.loss, r.hint.observed); loss > 0 {
				l.losses.rate, l.losses.samples = loss, lossHint
			}
		}
	}
	return l
}
