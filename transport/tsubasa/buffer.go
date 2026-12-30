package tsubasa

import "golang.org/x/exp/slices"

// A numbered packet can outlive its writer (repairs) or its receive stripe
// (unread stream data). All references after admission belong to the session
// lock. The inbox only gets exclusive ownership of unused buffers.
type packetBuffer struct {
	data  []byte
	owner *packetBuffers
	refs  int
}

// The stream budget counts a packet as 1400 bytes. Charge larger buffers
// at capacity as well, so a large MTU cannot multiply the idle footprint.
func (b *packetBuffer) cost() uint64 {
	const packetSize = 1400
	return uint64(max(packetSize, cap(b.data)))
}

func (b *packetBuffer) retain() *packetBuffer {
	if b != nil {
		b.refs++
	}
	return b
}

func (b *packetBuffer) release() {
	if b == nil {
		return
	}
	b.refs--
	if b.refs == 0 {
		b.owner.put(b)
	}
}

// Keep at most one eighth of the receive window for reuse. Track the low
// water mark so an idle connection sheds its spare capacity on the sweep.
type packetBuffers struct {
	free  []*packetBuffer
	low   int
	bytes uint64
	limit uint64
}

func (p *packetBuffers) pop() *packetBuffer {
	i := len(p.free) - 1
	b := p.free[i]
	p.free[i] = nil
	p.free = p.free[:i]
	p.low = min(p.low, i)
	p.bytes -= b.cost()
	return b
}

func (p *packetBuffers) get(size int) *packetBuffer {
	for len(p.free) != 0 {
		b := p.pop()
		if cap(b.data) >= size {
			b.data = b.data[:0]
			b.refs = 1
			return b
		}
	}
	return &packetBuffer{data: slices.Grow([]byte(nil), size), owner: p, refs: 1}
}

func (p *packetBuffers) put(b *packetBuffer) {
	if size := b.cost(); p.bytes+size <= p.limit {
		p.bytes += size
		p.free = append(p.free, b)
	}
}

func (p *packetBuffers) trim() {
	for _, b := range p.free[:p.low] {
		p.bytes -= b.cost()
	}
	p.free = slices.Delete(p.free, 0, p.low)
	p.low = len(p.free)
}
