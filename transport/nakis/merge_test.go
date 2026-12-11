package nakis

import (
	"sync"
	"testing"
	"time"
)

type sink struct {
	mu    sync.Mutex
	sizes []int
	pads  []int
	total int
}

func (s *sink) emit(wire []byte, pad int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sizes = append(s.sizes, len(wire)-Headroom)
	s.pads = append(s.pads, pad)
	s.total += len(wire) - Headroom + pad
	return nil
}

func TestGatePlanSizes(t *testing.T) {
	s := &sink{}
	plan := []Range{{Min: 100, Max: 100}, {Min: 50, Max: 50}, {Min: 70, Max: 70}}
	g := NewGate(GateOptions{Pack: 20480, Tail: 512, Head: Headroom, Plan: plan, Pad: true, Fill: 5 * time.Millisecond}, s.emit)
	g.Feed(make([]byte, 220))
	g.Flush()
	g.Close()
	if len(s.sizes) != 3 {
		t.Fatalf("frames %v", s.sizes)
	}
	if s.sizes[0] != 100 || s.sizes[1] != 50 || s.sizes[2] != 70 {
		t.Fatalf("frames %v", s.sizes)
	}
	if s.total != 220 {
		t.Fatalf("total %d", s.total)
	}
}

func TestGatePlanFillsTail(t *testing.T) {
	s := &sink{}
	plan := []Range{{Min: 100, Max: 100}}
	g := NewGate(GateOptions{Pack: 20480, Tail: 512, Head: Headroom, Plan: plan, Pad: true, Fill: 3 * time.Millisecond}, s.emit)
	g.Feed(make([]byte, 40))
	time.Sleep(20 * time.Millisecond)
	g.Close()
	if len(s.sizes) != 1 || s.sizes[0] != 40 {
		t.Fatalf("frames %v", s.sizes)
	}
	if len(s.pads) != 1 || s.pads[0] != 60 {
		t.Fatalf("pads %v", s.pads)
	}
}

func TestGateMerge(t *testing.T) {
	s := &sink{}
	g := NewGate(GateOptions{Pack: 2048, Tail: 64, Head: Headroom, Fill: time.Millisecond}, s.emit)
	g.Feed(make([]byte, 1024))
	g.Feed(make([]byte, 1024))
	g.Flush()
	g.Close()
	if s.total != 2048 {
		t.Fatalf("total %d", s.total)
	}
	for _, n := range s.sizes {
		if n > 2048 {
			t.Fatalf("oversize frame %d", n)
		}
	}
}

func TestBoxBundle(t *testing.T) {
	b := NewBox(2048, 0)
	one := GetBuf(600)
	two := GetBuf(600)
	b.Sprinkle(one)
	b.Sprinkle(two)
	out, merged := b.Bundle(nil)
	if !merged || len(out) != 1200 {
		t.Fatalf("bundle %d %v", len(out), merged)
	}
	if !b.Empty() {
		t.Fatal("box not empty")
	}
	b.Dispose()
}
