package tsubasa

// Flow credit counts outer packets in both directions. It is independent
// of the byte windows a reader advertises for its streams.
const (
	creditEntrySize = 1 + 2 // path ID and packet count
	trialCredit     = 1     // reports and probes only
	reservedCredit  = 4     // minimum allowance for reports and probes
)

type flowBudget struct {
	credit                     uint16
	first, incoming, peerFirst uint64
	acknowledged               uint64 // packets the peer had received before this flow
	settled, active            bool
}

func (s *session) beginFlow(p *udpPath) {
	f := &p.budget
	f.credit = s.credits[p.id]
	if s.wire.keys != nil {
		f.first = s.wire.keys.seq[p.id].Load()
	}
	f.incoming = p.rx.packets
	if f.incoming > 0 {
		f.peerFirst = (p.rx.counter & (numberLimit - 1)) + 1
	}
	f.acknowledged = p.tx.last.packets
}

// The first report on a replacement may count packets received on the
// previous flow. Resolve that boundary before measuring delivery again.
func (f *flowBudget) report(a deliverySample) bool {
	if f.settled || a.number < f.first {
		return false
	}
	f.settled = true
	count := a.number - f.first + 1
	if a.packets > count {
		f.acknowledged = max(f.acknowledged, a.packets-count)
	}
	return f.first != 0
}

func (p *udpPath) carried() uint64 {
	f := &p.budget
	n := p.rx.packets - min(p.rx.packets, f.incoming)
	if f.settled && p.tx.last.packets > f.acknowledged {
		n += p.tx.last.packets - f.acknowledged
	}
	return n
}

func (p *udpPath) sentOnFlow() uint64 {
	return p.tx.next - min(p.tx.next, p.budget.first)
}

func (p *udpPath) usedOnFlow() uint64 {
	n := p.sentOnFlow()
	if p.rx.packets > p.budget.incoming {
		next := (p.rx.counter & (numberLimit - 1)) + 1
		n = max(n, next-min(next, p.budget.peerFirst))
	}
	return n
}

func flowShare(credit uint16) uint64 {
	n := int(credit)
	return uint64(max(1, (n-max(n/5, reservedCredit))/2))
}

// Reserve the queued packets as well. Their numbers are assigned later,
// when the writer takes the batch under the same session lock.
func (p *udpPath) spent() bool {
	f := &p.budget
	if f.credit <= trialCredit {
		return f.credit == trialCredit
	}
	// A mandatory greeting can take the entire share on a short flow.
	// Leave room for one useful packet before handing it back.
	if !f.active && p.writes.pending == 0 {
		return false
	}
	return p.sentOnFlow()+uint64(p.writes.pending) >= flowShare(f.credit)
}

func (p *udpPath) saveCredit() bool {
	f := &p.budget
	return f.credit > trialCredit || f.credit == trialCredit && !f.settled && p.sentOnFlow() >= reservedCredit
}

func (s *session) applyCredits(credits [maxPaths]uint16) {
	if credits == s.credits {
		return
	}
	s.credits = credits
	for i, p := range s.paths {
		if p != nil {
			p.budget.credit = credits[i]
		}
	}
	s.selectPaths()
	s.pathChanged()
}

func (s *session) setCredit(id byte, packets uint16) {
	if s.credits[id] == packets {
		return
	}
	next := s.credits
	next[id] = packets
	s.applyCredits(next)
	if s.wire.caps&capCredit == 0 {
		return
	}
	var value []byte
	for id, n := range next {
		if n != 0 {
			value = be.AppendUint16(append(value, byte(id)), n)
		}
	}
	s.declare(fieldCredit, value)
}
