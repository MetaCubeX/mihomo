//go:build !no_tsubasa

package tsubasa

import (
	"bytes"
	"testing"
	"time"
)

type sentFrames [][]byte

func (out *sentFrames) emit(own []byte) error {
	*out = append(*out, bytes.Clone(own))
	return nil
}

func (out sentFrames) receive(t *testing.T, r *receiver, lost int, deliver func(streamFrame)) {
	t.Helper()
	for i, raw := range out {
		if i == lost {
			continue
		}
		pn, back, frames, own, err := parseStreamPacket(raw)
		if err != nil {
			t.Fatal(err)
		}
		if err := r.accept(pn, back, frames, own, deliver); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSenderStripe(t *testing.T) {
	var s sender
	s.init()
	now := time.Now()
	var out sentFrames
	for i := 0; i < stripeSize; i++ {
		f := streamFrame{kind: frameData, data: bytes.Repeat([]byte{byte(i)}, i+1)}
		if err := s.queue(f, true, 1200, now, out.emit); err != nil {
			t.Fatal(err)
		}
		f.data[0] = 255
	}
	if len(out) != stripeSize+2 || len(s.pending) != stripeSize || len(s.sources) != 0 {
		t.Fatal("expected eight members and two repairs")
	}
	for lost := 0; lost < stripeSize; lost++ {
		var r receiver
		var counts [stripeSize]int
		out.receive(t, &r, lost, func(f streamFrame) {
			if f.kind != frameData || len(f.data) == 0 || int(f.data[0])+1 != len(f.data) {
				t.Fatalf("unexpected frame %+v", f)
			}
			counts[f.data[0]]++
		})
		for i, n := range counts {
			if n != 1 {
				t.Fatalf("dropped %d, delivered %d %d times", lost, i, n)
			}
		}
	}
}

func TestSenderPartialStripe(t *testing.T) {
	var s sender
	s.init()
	var out sentFrames
	now := time.Now()
	if err := s.queue(streamFrame{kind: framePing}, true, 1200, now, out.emit); err != nil {
		t.Fatal(err)
	}
	ack := &ackReport{largest: 1, next: 2}
	if !s.ack(ack, now) || s.ack(ack, now) || s.floor() != 1 {
		t.Fatal("early ACK retired open stripe")
	}
	if ok, err := s.tick(now.Add(stripeWait), out.emit); err != nil || !ok || len(out) != 3 || s.floor() != 4 {
		t.Fatalf("partial stripe failed to flush: %v", err)
	}
	for _, raw := range out[1:] {
		pn, back, frames, _, err := parseStreamPacket(raw)
		if err != nil || pn-back != 1 || len(frames) != 1 || frames[0].kind != frameRepair {
			t.Fatalf("unexpected repair %x", raw)
		}
	}
}

func TestSenderSkipsLostDatagram(t *testing.T) {
	var s sender
	s.init()
	var out sentFrames
	now := time.Now()
	for _, kind := range []byte{framePing, frameDatagram, frameData} {
		if err := s.queue(streamFrame{kind: kind}, false, 1200, now, out.emit); err != nil {
			t.Fatal(err)
		}
	}
	var r receiver
	data := 0
	deliver := func(f streamFrame) {
		if f.kind == frameData {
			data++
		}
	}
	out.receive(t, &r, 1, deliver)
	if !s.ack(r.report(), now) || s.floor() != 3 {
		t.Fatal("failed to skip lost datagram")
	}
	if ok, err := s.tick(now.Add(s.rto), out.emit); err != nil || !ok || len(out) != 5 || !bytes.Equal(out[2], out[3]) {
		t.Fatalf("expected identical retry and watermark probe: %v", err)
	}
	out[3:].receive(t, &r, -1, deliver)
	if !s.ack(r.report(), now) || data != 1 || len(s.pending) != 0 {
		t.Fatal("probe failed to advance ACK or duplicate data delivered")
	}
}

func TestSenderBurstRecovery(t *testing.T) {
	var s sender
	s.init()
	now := time.Now()
	var out sentFrames
	for i := 0; i < 32; i++ {
		if err := s.queue(streamFrame{kind: frameData, offset: uint64(i)}, false, 1200, now, out.emit); err != nil {
			t.Fatal(err)
		}
	}
	var r receiver
	delivered := 0
	deliver := func(streamFrame) { delivered++ }
	// 前 20 包连续丢失，其余已到达。未推进累计确认的报告也能触发提前重传。
	out[20:].receive(t, &r, -1, deliver)
	if s.ack(r.report(), now) {
		t.Fatal("gap report falsely advanced cumulative ACK")
	}
	if ok, err := s.tick(now.Add(time.Millisecond), out.emit); !ok || err != nil || len(out) != 32 {
		t.Fatal("retried before reorder delay")
	}
	now = now.Add(30 * time.Millisecond)
	if ok, err := s.tick(now, out.emit); !ok || err != nil || len(out) != 32+retryBatch {
		t.Fatalf("unexpected initial batch: %d packets, %v", len(out)-32, err)
	}
	out[32:].receive(t, &r, -1, deliver)
	if !s.ack(r.report(), now) || s.floor() != retryBatch+1 {
		t.Fatal("first batch did not advance cumulative ACK")
	}
	before := len(out)
	if ok, err := s.tick(now, out.emit); !ok || err != nil || len(out)-before > retryBatch {
		t.Fatalf("unexpected follow-up batch: %d packets, %v", len(out)-before, err)
	}
	out[before:].receive(t, &r, -1, deliver)
	if !s.ack(r.report(), now) || len(s.pending) != 0 || delivered != 32 {
		t.Fatalf("burst not recovered, delivered %d frames", delivered)
	}
}

func TestSenderControlReserve(t *testing.T) {
	var s sender
	s.init()
	s.window = sendWindow
	now := time.Now()
	queue := func(f streamFrame) error {
		return s.queue(f, false, 1200, now, func([]byte) error { return nil })
	}
	for i := 0; i < sendWindow; i++ {
		if err := queue(streamFrame{kind: frameData}); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []streamFrame{
		{kind: frameData}, {kind: frameData, fin: true, data: []byte{1}},
		{kind: frameOpen}, {kind: frameDatagram},
	} {
		if err := queue(f); err != errSendWindow {
			t.Fatalf("frame %+v consumed control reserve", f)
		}
	}
	for i := 0; i < controlReserve; i++ {
		f := streamFrame{kind: frameData, fin: true, id: uint64(i)}
		if i%2 == 1 {
			f = streamFrame{kind: frameLimit, id: uint64(i)}
		}
		if err := queue(f); err != nil {
			t.Fatalf("control %d: %v", i, err)
		}
	}
	if err := queue(streamFrame{kind: frameReset}); err != errSendWindow {
		t.Fatal("unbounded control queue")
	}
}

func TestSenderTimeout(t *testing.T) {
	var s sender
	s.init()
	now := time.Now()
	var out sentFrames
	for i := 0; i < 32; i++ {
		if err := s.queue(streamFrame{kind: framePing}, false, 1200, now, out.emit); err != nil {
			t.Fatal(err)
		}
	}
	if !s.full() {
		t.Fatal("window not enforced")
	}
	for i := 0; i < 10; i++ {
		now = now.Add(4 * time.Second)
		ok, err := s.tick(now, out.emit)
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			if len(out) != 32+retryBatch+7 || s.window != 16 {
				t.Fatal("unexpected retry count or window size")
			}
			for _, retry := range out[32+retryBatch:] {
				if !bytes.Equal(retry, out[0]) {
					t.Fatal("stalled ACK triggered retransmission beyond first batch")
				}
			}
			return
		}
	}
	t.Fatal("missing timeout")
}
