//go:build !no_tsubasa

package tsubasa

import (
	"bytes"
	"reflect"
	"testing"
)

func TestFECWire(t *testing.T) {
	sources := [][]byte{{0x80, 0xff, 5}, {}, {0xf5}, {0x16, 0xbe, 0xa2, 0xfe}}
	for seed, want := range map[uint32][]byte{
		0xf1234567: {0, 0xf8, 0x35, 0xc9, 0xe9, 0xd9},
		225:        {0, 0xc8, 0xd7, 0xf9, 0xd2, 0x8c}, // 首个系数的低字节为 0，按 1 处理。
	} {
		if got := handshakeFEC.encodeRepair(sources, seed); !bytes.Equal(got, want) {
			t.Fatalf("seed %x: got %x, want %x", seed, got, want)
		}
	}
}

func TestStreamFECWire(t *testing.T) {
	// 流与握手使用不同的系数。固定跨越两个 64 位字的向量，避免收发两端一起改错。
	want := []byte{0xaf, 0xcd, 0x1d, 0x7b, 0x39, 0xa8, 0x20, 0xe2,
		0xf4, 0x65, 0xb9, 0xa1, 0x6a, 0x9e, 0x78, 0x6e}
	got := make([]byte, len(want))
	streamFEC.mix(nil, got, make([][]byte, len(got)), 0)
	if !bytes.Equal(got, want) {
		t.Fatalf("stream repair coefficients %x, want %x", got, want)
	}
}

func TestFECRecover(t *testing.T) {
	want := [][]byte{{}, {3, 4}, bytes.Repeat([]byte{0xff}, 300), {7}}
	repairs := make(map[uint32][]byte)
	for seed := uint32(0); seed < 8; seed++ {
		repairs[seed] = handshakeFEC.encodeRepair(want, seed)
	}
	for mask := 0; mask < 1<<len(want); mask++ {
		got := append([][]byte(nil), want...)
		for i := range got {
			if mask&(1<<i) != 0 {
				got[i] = nil
			}
		}
		if !handshakeFEC.recoverSources(got, repairs) || !reflect.DeepEqual(got, want) {
			t.Fatalf("failed to recover loss mask %04b", mask)
		}
	}
}

func TestFECRank(t *testing.T) {
	want := [][]byte{{1}, {2, 3}}
	got := make([][]byte, 2)
	// 这两个种子的前两个系数均为 65，收到两包仍然无法解出。
	repairs := map[uint32][]byte{0: handshakeFEC.encodeRepair(want, 0), 49410: handshakeFEC.encodeRepair(want, 49410)}
	if handshakeFEC.recoverSources(got, repairs) || got[0] != nil || got[1] != nil {
		t.Fatal("dependent repairs should leave sources missing")
	}
	repairs[1] = handshakeFEC.encodeRepair(want, 1)
	if !handshakeFEC.recoverSources(got, repairs) || !reflect.DeepEqual(got, want) {
		t.Fatal("independent repair should enable recovery")
	}
}

func TestFECBounds(t *testing.T) {
	sources := make([][]byte, 512)
	for i := range sources {
		sources[i] = []byte{}
	}
	repair := handshakeFEC.encodeRepair(sources, 0)
	sources[511] = nil
	if !handshakeFEC.recoverSources(sources, map[uint32][]byte{0: repair}) || sources[511] == nil {
		t.Fatal("failed to recover empty source at index 511")
	}
	for _, invalid := range [][][]byte{nil, {nil}, append(sources, []byte{}), {make([]byte, 65536)}} {
		if handshakeFEC.encodeRepair(invalid, 0) != nil || handshakeFEC.recoverSources(invalid, nil) {
			t.Fatal("accepted incomplete or oversized generation")
		}
	}
	for _, bad := range [][]byte{{0}, {0, 1}, {0, 0, 1}, make([]byte, 65538)} {
		got := [][]byte{nil}
		if handshakeFEC.recoverSources(got, map[uint32][]byte{225: bad}) || got[0] != nil {
			t.Fatalf("accepted malformed repair of size %d", len(bad))
		}
	}
}
