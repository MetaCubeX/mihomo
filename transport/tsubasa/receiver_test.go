//go:build !no_tsubasa

package tsubasa

import "testing"

func memberPacket(pn, id uint64, data string) []byte {
	p := appendFrameInts(nil, pn, pn-1)
	p = appendStreamFrame(p, streamFrame{kind: frameMember, id: id, offset: pn - 1})
	return appendStreamFrame(p, streamFrame{kind: frameData, id: 1, data: []byte(data)})
}

func repairFrame(seed uint32, span uint64, packets ...[]byte) streamFrame {
	var sources [][]byte
	for _, p := range packets {
		mid := (len(p) + 1) / 2
		sources = append(sources, p[:mid], p[mid:])
	}
	return streamFrame{kind: frameRepair, id: 1, offset: span, value: uint64(len(packets)),
		seed: seed, data: streamFEC.encodeRepair(sources, seed)}
}

func TestReceiverRecovery(t *testing.T) {
	var r receiver
	var got string
	send := func(raw []byte) {
		t.Helper()
		pn, back, frames, own, err := parseStreamPacket(raw)
		if err != nil {
			t.Fatal(err)
		}
		if frames[0].kind == frameGone {
			frames = frames[1:]
		}
		if err := r.accept(pn, back, frames, own, func(f streamFrame) {
			if f.kind != frameData && f.kind != framePing {
				t.Fatalf("unexpected frame %d", f.kind)
			}
			got += string(f.data)
		}); err != nil {
			t.Fatal(err)
		}
	}
	packets := [][]byte{memberPacket(1, 0, "A"), memberPacket(3, 1, "lost"), memberPacket(5, 2, "B")}
	send(appendStreamFrame([]byte{6, 5}, repairFrame(0, 4, packets...)))
	send(append([]byte{0, 1, frameGone}, packets[0]...))
	send(packets[2])
	if a := r.report(); a.next != 2 || len(a.stripes) != 1 || a.stripes[0] != (stripeStatus{first: 1, packets: 2, repairs: 1}) {
		t.Fatalf("unexpected partial report %+v", a)
	}
	last := appendStreamFrame([]byte{7, 6}, repairFrame(1, 4, packets...))
	send(last)
	send(last)
	send(packets[1])
	send([]byte{4, 3, framePing})
	send([]byte{2, 1, framePing})
	if got != "ABlost" || r.buffered != 0 {
		t.Fatalf("delivered %q, retained %d bytes", got, r.buffered)
	}
	a := r.report()
	if a.largest != 7 || a.settled != 8 || a.next != 8 || len(a.stripes) != 1 ||
		a.stripes[0] != (stripeStatus{first: 1, whole: true, packets: 3, repairs: 2}) {
		t.Fatalf("unexpected recovered report %+v", a)
	}
	send([]byte{9, 1, framePing})
	send(packets[0])
	if a := r.report(); len(a.stripes) != 0 || a.next != 8 || got != "ABlost" {
		t.Fatalf("unexpected report after retirement %+v, data %q", a, got)
	}
}

func TestReceiverReportWindow(t *testing.T) {
	var r receiver
	deliver := func(streamFrame) {}
	if a := r.report(); a.next != 1 || a.largest != 0 || a.settled != 1 {
		t.Fatalf("unexpected initial report %+v", a)
	}
	for pn := uint64(66); pn > 0; pn -= 2 {
		own := []byte{byte(pn), byte(pn - 1), frameMember, 0, 0}
		if err := r.accept(pn, pn-1, []streamFrame{{kind: frameMember}}, own, deliver); err != nil {
			t.Fatal(err)
		}
	}
	a := r.report()
	if len(a.stripes) != 32 || !a.more || a.next != 1 {
		t.Fatalf("unexpected truncated report %+v", a)
	}
	for i, s := range a.stripes {
		if s.first != uint64(2*i+2) {
			t.Fatalf("stripe %d out of order: %+v", i, s)
		}
	}
	if err := r.accept(67, 2, nil, nil, deliver); err != nil {
		t.Fatal(err)
	}
	if a := r.report(); a.next != 65 || a.more || len(a.stripes) != 1 || a.stripes[0].first != 66 || r.buffered != 5 {
		t.Fatalf("unexpected report after advancing floor %+v", a)
	}
	if err := r.accept(65+receiveWindow, 1, nil, nil, deliver); err == nil {
		t.Fatal("accepted excessive packet number gap")
	}
}

func TestReceiverRejectsInvalidRecovery(t *testing.T) {
	for _, raw := range [][]byte{
		memberPacket(1, 1, "wrong index"),
		memberPacket(2, 0, "outside span"),
		append([]byte{0, 1, frameGone}, memberPacket(1, 0, "report")...),
		appendStreamFrame(memberPacket(1, 0, "nested"), streamFrame{kind: frameRepair}),
	} {
		var r receiver
		frames := []streamFrame{repairFrame(0, 0, raw), repairFrame(1, 0, raw)}
		if err := r.accept(2, 1, frames, nil, func(streamFrame) { t.Fatal("delivered invalid recovery") }); err == nil {
			t.Fatalf("accepted invalid recovery %x", raw)
		}
	}
}
