package tsubasa

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/rand"
	"testing"

	"github.com/metacubex/mihomo/common/once"
)

// Keep the original table-based implementation independent of reedsolomon
// for wire compatibility checks and side-by-side benchmarks.
var referenceTables = once.OnceValues(func() (*[gfSize][gfSize]byte, *[gfSize]byte) {
	product := new([gfSize][gfSize]byte)
	reciprocal := new([gfSize]byte)
	for a := 1; a < gfSize; a++ {
		v := a
		for bit := 1; bit < gfSize; bit <<= 1 {
			for b := 0; b < bit; b++ {
				product[a][bit+b] = product[a][b] ^ byte(v)
				if product[a][bit+b] == 1 {
					reciprocal[a] = byte(bit + b)
				}
			}
			v <<= 1
			if v >= gfSize {
				v ^= 0x11d
			}
		}
	}
	return product, reciprocal
})

func referenceAddScaled(dst, src []byte, mul *[gfSize]byte) {
	for i, v := range src {
		dst[i] ^= mul[v]
	}
}

func referenceCoefficients(seed uint32, count int, legacy bool) []byte {
	row := make([]byte, count)
	const step = 0x9e3779b97f4a7c15
	state := uint64(seed) * step
	if legacy {
		state = uint64(seed)*2 + 1
	}
	var word uint64
	for i := range row {
		if legacy {
			state ^= state << 13
			state ^= state >> 7
			state ^= state << 17
			word = state
		} else if i%8 == 0 {
			state += step
			word = (state ^ (state >> 30)) * 0xbf58476d1ce4e5b9
			word = (word ^ (word >> 27)) * 0x94d049bb133111eb
			word ^= word >> 31
		}
		row[i] = byte(word)
		if row[i] == 0 {
			row[i] = 1
		}
		word >>= 8
	}
	return row
}

func referenceAddSymbol(dst, src []byte, mul *[gfSize]byte) {
	dst[0] ^= mul[byte(len(src)>>8)]
	dst[1] ^= mul[byte(len(src))]
	referenceAddScaled(dst[symbolLengthSize:], src, mul)
}

func halves(packets [][]byte) [][]byte {
	out := make([][]byte, 0, 2*len(packets))
	for _, p := range packets {
		mid := (len(p) + 1) / 2
		out = append(out, p[:mid], p[mid:])
	}
	return out
}

func referenceEncodeRepair(packets [][]byte, seed uint32, legacy bool) []byte {
	width := 0
	for _, p := range packets {
		if len(p) > width {
			width = len(p)
		}
	}
	out := make([]byte, width+symbolLengthSize)
	product, _ := referenceTables()
	for i, c := range referenceCoefficients(seed, len(packets), legacy) {
		referenceAddSymbol(out, packets[i], &product[c])
	}
	return out
}

// referenceRecoverSymbols eliminates known columns before solving for the erasures.
// A dependent row is harmless. Only commit the result when all lengths fit.
func referenceRecoverSymbols(src [][]byte, repairs []repair, legacy bool) bool {
	missing := make([]int, 0, len(repairs))
	for i, p := range src {
		if p == nil {
			missing = append(missing, i)
		}
	}
	n := len(missing)
	if n == 0 {
		return true
	}
	if len(repairs) < n {
		return false
	}
	basis := make([][]byte, n)
	width := len(repairs[0].data)
	if width < symbolLengthSize {
		return false
	}
	product, reciprocal := referenceTables()
	rank := 0
	for _, r := range repairs {
		if len(r.data) != width {
			return false
		}
		row := make([]byte, n+width)
		copy(row[n:], r.data)
		cs := referenceCoefficients(r.seed, len(src), legacy)
		for i, p := range src {
			if len(p)+symbolLengthSize > width {
				return false
			}
			if p != nil {
				referenceAddSymbol(row[n:], p, &product[cs[i]])
			}
		}
		for i, pos := range missing {
			row[i] = cs[pos]
		}
		for i, v := range row[:n] {
			if v == 0 {
				continue
			}
			if basis[i] != nil {
				referenceAddScaled(row[i:], basis[i][i:], &product[v])
				continue
			}
			mul := &product[reciprocal[v]]
			for j := i; j < len(row); j++ {
				row[j] = mul[row[j]]
			}
			basis[i] = row
			rank++
			break
		}
		if rank == n {
			break
		}
	}
	if rank != n {
		return false
	}
	for i := n - 1; i >= 0; i-- {
		for j := 0; j < i; j++ {
			if c := basis[j][i]; c != 0 {
				referenceAddScaled(basis[j][n:], basis[i][n:], &product[c])
			}
		}
		if int(binary.BigEndian.Uint16(basis[i][n:])) > width-symbolLengthSize {
			return false
		}
	}
	for i, pos := range missing {
		body := basis[i][n:]
		size := int(binary.BigEndian.Uint16(body))
		body = body[symbolLengthSize:]
		src[pos] = body[:size:size]
	}
	return true
}

func TestFEC(t *testing.T) {
	product, inverse := referenceTables()
	f := fecTables()
	var parity fecParity
	var scratch []byte
	rng := rand.New(rand.NewSource(1))
	src := make([]byte, DefaultMTU)
	rng.Read(src)
	got, want := make([]byte, len(src)), make([]byte, len(src))
	for i := range f.product {
		if f.product[i] != product[i] || f.inverse[i] != inverse[i] {
			t.Fatalf("field mismatch for coefficient %d", i)
		}
		for _, n := range []int{0, 1, 31, 32, 33, 63, 64, 65, minScaleBytes - 1, minScaleBytes, 700, 1400} {
			copy(got, src)
			copy(want, src)
			f.addScaled(&parity, got[1:], src[3:3+n], byte(i))
			referenceAddScaled(want[1:], src[3:3+n], &product[i])
			if !bytes.Equal(got, want) {
				t.Fatalf("product mismatch for coefficient %d, length %d", i, n)
			}
			// A second contribution with the same coefficient must accumulate.
			f.addScaled(&parity, got[1:], src[2:2+n], byte(i))
			referenceAddScaled(want[1:], src[2:2+n], &product[i])
			if !bytes.Equal(got, want) {
				t.Fatalf("repeated coefficient %d, length %d", i, n)
			}
			f.scale(&parity, got[1:1+n], byte(i), &scratch)
			for j, v := range want[1 : 1+n] {
				want[1+j] = product[i][v]
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("scaling mismatch for coefficient %d, length %d", i, n)
			}
		}
	}

	packets := make([][]byte, maxFECGroup)
	for i := range packets {
		packets[i] = make([]byte, rng.Intn(DefaultMTU))
		rng.Read(packets[i])
	}
	for _, legacy := range []bool{false, true} {
		for _, count := range []int{1, groupSize, maxStripeSize, 2 * maxStripeSize, maxFECGroup} {
			var repairs []repair
			for i := 0; i < 5; i++ {
				seed := repairSeed(0, i)
				want := referenceEncodeRepair(packets[:count], seed, legacy)
				if !bytes.Equal(encodeRepair(packets[:count], seed, legacy), want) {
					t.Fatalf("repair mismatch for %d sources, seed %d, legacy %t", count, seed, legacy)
				}
				repairs = append(repairs, repair{seed, want})
			}
			got := append([][]byte(nil), packets[:count]...)
			for i := 0; i < min(3, count); i++ {
				got[i] = nil
			}
			if !recoverSymbols(got, repairs, legacy) {
				t.Fatalf("recovery failed for %d sources, legacy %t", count, legacy)
			}
			for i, p := range got {
				if !bytes.Equal(p, packets[i]) {
					t.Fatalf("recovered source %d of %d, legacy %t", i, count, legacy)
				}
			}
		}
	}

	// Reuse the output across different widths, including unequal halves.
	var work stripeFEC
	var batch []byte
	for _, tc := range []struct {
		count, size, first, lost int
		whole                    bool
		spare, shorter           int
	}{
		{256, 1400, 0, 2, true, repairAlignment, 0},
		{256, 1410, 4, 3, true, 0, 0},
		{256, 1400, 8, 4, false, 0, 0},
		{256, 1425, 0, 6, false, repairAlignment, 0},
		{256, 1409, 0, 8, true, repairAlignment, 0},
		{256, 1425, 0, 8, false, 0, 0},
		{256, 1408, 12, 4, true, repairAlignment, 0},
		// Partial first and second blocks, with two common packet sizes.
		{minBatchColumns, 1408, 0, 4, true, 0, maxRepairTail},
		{237, 1410, 4, 4, true, repairAlignment, 8},
		{230, 1425, 0, 6, false, repairAlignment, 16},
		{256, 1425, 0, 6, false, 0, 16},
		// Wide length differences, including both orders of a full
		// block and a block encoded one column at a time.
		{192, 1410, 0, 4, true, 0, 256},
		{256, 1410, 8, 8, true, repairAlignment, 256},
		{256, 1425, 8, 8, false, repairAlignment, 512},
		{256, 1425, 0, 6, false, 0, -512},
		{192, 1408, 0, 35, true, 0, 0},
	} {
		src := packets[:tc.count]
		for i := range src {
			// Spare capacity in a retained packet need not be zero.
			src[i] = make([]byte, tc.size+tc.spare)
			rng.Read(src[i])
			src[i] = src[i][:tc.size]
		}
		src[1] = src[1][:tc.size/2]
		for i := 1; i <= shortRepairTail; i++ {
			src[i+1] = src[i+1][:tc.size-i]
		}
		// A negative difference shortens the first half instead.
		if tc.shorter < 0 {
			for i := 1; i < len(src)/2; i++ {
				src[i] = src[i][:tc.size+tc.shorter]
			}
		} else {
			for i := len(src) / 2; i < len(src); i++ {
				src[i] = src[i][:tc.size-tc.shorter]
			}
		}
		if !tc.whole {
			src = halves(src)
		}
		repairs := make([]repair, tc.lost)
		for i := range repairs {
			seed := repairSeed(0, tc.first+i)
			repairs[i] = repair{seed, referenceEncodeRepair(src, seed, false)}
			if !bytes.Equal(encodeRepair(src, seed, false), repairs[i].data) {
				t.Fatalf("single repair %d for %+v", i, tc)
			}
		}
		width := len(src[0]) + symbolLengthSize
		for _, index := range []int{tc.first, repairBatchLimit} {
			// Neither the next field in the send buffer nor the extra bytes
			// of a retained packet are part of the repair.
			buf := make([]byte, width+repairAlignment)
			tail := buf[width:]
			rng.Read(tail)
			before := bytes.Clone(tail)
			work.encodeSingle(buf[:width], src, index)
			want := referenceEncodeRepair(src, repairSeed(0, index), false)
			if !bytes.Equal(buf[:width], want) || !bytes.Equal(tail, before) {
				t.Fatalf("stream repair %d for %+v", index, tc)
			}
		}
		count := min(batchCapacity(tc.first), tc.lost)
		batch = work.encodeBatch(batch, src, tc.first, count, width, 0)
		for i, r := range repairs[:count] {
			if len(batch) != count*width || !bytes.Equal(batch[i*width:(i+1)*width], r.data) {
				t.Fatalf("batch repair %d for %+v", i, tc)
			}
		}
		got := append([][]byte(nil), src...)
		got[0] = nil
		if !solveSymbols(got, repairs[:1], false, &work) || !bytes.Equal(got[0], src[0]) {
			t.Fatalf("single recovery failed for %+v", tc)
		}
		for i := range repairs {
			got[i*(len(src)-1)/(tc.lost-1)] = nil
		}
		if solveSymbols(got, repairs[:tc.lost-1], false, &work) {
			t.Fatalf("recovered with too few repairs for %+v", tc)
		}
		if !solveSymbols(got, repairs, false, &work) {
			t.Fatalf("batch recovery failed for %+v", tc)
		}
		for i := range got {
			if !bytes.Equal(got[i], src[i]) {
				t.Fatalf("batch source %d for %+v", i, tc)
			}
		}
	}
}

func BenchmarkFEC(b *testing.B) {
	for _, tc := range []struct {
		count, size, missing, shorter int
	}{
		{16, 64, 1, 0},
		{16, 1400, 1, 0},
		{192, 1410, 4, 0},
		{256, 1400, 3, 0},
		{256, 1410, 4, 256},
		{512, 700, 6, 0},
		{512, 713, 6, 8},
	} {
		rng := rand.New(rand.NewSource(1))
		shape := fmt.Sprintf("%dx%d", tc.count, tc.size)
		if tc.shorter > 0 {
			shape += fmt.Sprintf("-%d", tc.size-tc.shorter)
		}
		packets := make([][]byte, tc.count)
		for i := range packets {
			packets[i] = make([]byte, tc.size)
			rng.Read(packets[i])
			if i >= tc.count/2 {
				packets[i] = packets[i][:tc.size-tc.shorter]
			}
		}
		repairs := make([]repair, tc.missing)
		for i := range repairs {
			seed := repairSeed(0, i)
			repairs[i] = repair{seed, referenceEncodeRepair(packets, seed, false)}
		}
		var work stripeFEC
		for _, impl := range []struct {
			name    string
			encode  func([][]byte, uint32, bool) []byte
			recover func([][]byte, []repair, bool) bool
		}{
			{"table", referenceEncodeRepair, referenceRecoverSymbols},
			{"reedsolomon", encodeRepair, func(src [][]byte, rs []repair, legacy bool) bool {
				return solveSymbols(src, rs, legacy, &work)
			}},
		} {
			name := shape + "/" + impl.name
			b.Run("encode/"+name, func(b *testing.B) {
				b.ReportAllocs()
				for i := 0; i < b.N; i++ {
					impl.encode(packets, repairSeed(0, i), false)
				}
			})
			if tc.count >= minBatchColumns {
				for _, count := range []int{repairBatchStep, repairBatchSize} {
					b.Run(fmt.Sprintf("encode%d/%s", count, name), func(b *testing.B) {
						b.ReportAllocs()
						for i := 0; i < b.N; i++ {
							for j := 0; j < count; j++ {
								impl.encode(packets, repairSeed(0, j), false)
							}
						}
					})
				}
			}
			b.Run("recover/"+name, func(b *testing.B) {
				src := append([][]byte(nil), packets...)
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					for j := range repairs {
						src[j] = nil
					}
					if !impl.recover(src, repairs, false) {
						b.Fatal("recovery failed")
					}
				}
			})
		}
		if tc.count >= minBatchColumns {
			for _, count := range []int{repairBatchStep, repairBatchSize} {
				b.Run(fmt.Sprintf("encode%d/%s/batch", count, shape), func(b *testing.B) {
					var buf []byte
					b.ReportAllocs()
					for i := 0; i < b.N; i++ {
						buf = work.encodeBatch(buf, packets, 0, count, tc.size+symbolLengthSize, 0)
					}
				})
			}
		}
		b.Run("encode/"+shape+"/stream", func(b *testing.B) {
			// A stream retains its input buffers and writes a single repair
			// directly into a reserved packet.
			src := make([][]byte, len(packets))
			for i, p := range packets {
				src[i] = append(make([]byte, 0, len(p)+repairAlignment), p...)
			}
			out := make([]byte, tc.size+symbolLengthSize)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				work.encodeSingle(extendSymbol(out[:0], len(out)), src, 0)
			}
		})
	}
}
