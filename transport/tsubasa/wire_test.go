//go:build !no_tsubasa

package tsubasa

import (
	"bytes"
	"encoding/binary"
	"math"
	"reflect"
	"testing"
)

func TestStreamWire(t *testing.T) {
	report := []byte{0, 16, 13, 10, 11, 0, 7, 9, 0, 5, 129, 2, 128, 8, 4, 1, 0, 15}
	body := []byte{
		128, 1, 128, 1,
		1, 1, 8, 128, 1, 2, 1, 2,
		3, 8, 99, 4, 8, 255, 5, 9, 2, 'o', 'k', 6,
		7, 8, 2, 3, 0x12, 0x34, 0x56, 0x78, 1, 'r',
		9, 10, 4, 5, 10, 11, 1, 'd', 11, 2, 8, 14, 9, 10,
	}
	want := []streamFrame{
		{kind: frameTally, tally: &ackReport{largest: 10, settled: 0, next: 11, more: true, stripes: []stripeStatus{
			{first: 1, whole: true}, {first: 6, packets: 256, repairs: 1024}, {first: 10},
		}}},
		{kind: frameGone},
		{kind: frameData, id: 8, offset: 128, fin: true, data: []byte{1, 2}},
		{kind: frameLimit, id: 8, value: 99},
		{kind: frameReset, id: 8, value: 255},
		{kind: frameOpen, id: 9, data: []byte("ok")},
		{kind: framePing},
		{kind: frameRepair, id: 8, offset: 2, value: 3, seed: 0x12345678, data: []byte("r")},
		{kind: frameAckFrequency, id: 10, value: 4, offset: 5},
		{kind: frameDatagram, id: 11, data: []byte("d")},
		{kind: frameMember, id: 2, offset: 8},
		{kind: frameWindows, id: 9, value: 10},
	}
	packet := append(bytes.Clone(report), body...)
	for _, tc := range []struct {
		p, own   []byte
		pn       uint64
		expected []streamFrame
	}{
		{report, nil, 0, want[:2]},
		{body, body, 128, want[2:]},
		{packet, body, 128, want},
	} {
		p := bytes.Clone(tc.p)
		pn, back, frames, own, err := parseStreamPacket(p)
		if err != nil || pn != tc.pn || back != tc.pn || !bytes.Equal(own, tc.own) ||
			!bytes.Equal(p, tc.p) || !reflect.DeepEqual(frames, tc.expected) {
			t.Fatalf("decode %x: pn=%d back=%d own=%x frames=%+v err=%v", p, pn, back, own, frames, err)
		}
	}
	got := []byte{0, 16}
	for i, f := range want {
		if i == 2 {
			got = append(got, body[:4]...)
		}
		got = appendStreamFrame(got, f)
	}
	if !bytes.Equal(got, packet) {
		t.Fatalf("encode %x, want %x", got, packet)
	}
}

func TestStreamWireBounds(t *testing.T) {
	tally := func(fields ...uint64) []byte {
		b := []byte{frameTally}
		for _, v := range fields {
			b = binary.AppendUvarint(b, v)
		}
		return append(binary.AppendUvarint([]byte{0}, uint64(len(b))), b...)
	}
	for n := 32; n <= 33; n++ {
		fields := []uint64{uint64(n), 0, 0, uint64(n*2 + 1), uint64(n - 1), 0}
		for i := 1; i < n; i++ {
			fields = append(fields, 1, 0)
		}
		if _, _, _, _, err := parseStreamPacket(tally(fields...)); (err == nil) != (n == 32) {
			t.Errorf("%d stripes: %v", n, err)
		}
	}
	for _, p := range [][]byte{
		nil, {0}, {0, 2, 15}, {0, 1, 6}, {0, 1, 15, 0, 0, 6},
		{1}, {1, 2, 6}, {1, 0, 2}, {1, 0, 15}, {1, 0, 13, 1, 1, 1, 0},
		{1, 0, 1, 2, 1, 1, 0}, {1, 0, 5, 1, 255}, bytes.Repeat([]byte{255}, 11),
		binary.AppendUvarint([]byte{1, 0, 10, 1}, math.MaxUint64),
		append(binary.AppendUvarint([]byte{1, 0, 1, 0, 1}, math.MaxUint64), 1, 'x'),
		tally(math.MaxUint64, 0, 0, 0), tally(3, 5, 0, 0), tally(3, 0, 5, 0),
		tally(3, 0, 0, math.MaxUint64), tally(3, 0, 0, 2, 3, 0),
		tally(3, 0, 0, 4, 1, 0, 0, 0), tally(3, 0, 0, 4, 1, 0, math.MaxUint64, 0),
		tally(3, 0, 0, 2, 1, 258, 0), tally(3, 0, 0, 2, 1, 1, 1025),
		tally(3, 0, 0, 2, 1, 1),
	} {
		if _, _, _, _, err := parseStreamPacket(p); err == nil {
			t.Errorf("accepted malformed packet %x", p)
		}
	}
	p := []byte{1, 0, 7, 1, 2, 3, 4, 5, 6, 7, 2, 'a', 'b'}
	for i := 3; i < len(p); i++ {
		if _, _, _, _, err := parseStreamPacket(p[:i]); err == nil {
			t.Errorf("accepted truncated repair %x", p[:i])
		}
	}
}
