package sudoku

import (
	"errors"

	"golang.org/x/exp/slices"
)

// Packed codec (data plane, 1.25x). The stream is a sequence of symbols,
// four per 5-byte group as the Layout puts them.
//
// Plaintext byte b maps to grid Grids[perm[b]] (perm keyed per direction)
// and is sent as the five hint values that grid has at the cells of a
// template, T being one of the 32 universal templates (five cells whose
// values tell all 288 grids apart):
//
//	symbol = sum(grid[T[i]] << 2i, i = 0..4)
//
// or, in the LowEntropy layout, as the rank of that symbol.
//
// The template changes every EpochSymbols symbols, drawn per epoch from a
// stream both directions share, so that the two directions never use the
// same template in the same epoch. The symbols that no plaintext byte maps
// to are padding: decoders skip them, which also lets encoders end every
// write on a whole group.

// EpochSymbols is the number of symbols, padding included, per epoch.
const EpochSymbols = 1 << 14

// Templates lists the 32 universal 5-cell templates in lexicographic order:
// every 5-cell set, in increasing cells, whose projection tells all 288
// grids apart.
var Templates = [32][5]uint8{
	{0, 1, 4, 10, 15}, {0, 1, 4, 11, 14}, {0, 1, 5, 10, 15}, {0, 1, 5, 11, 14},
	{0, 4, 5, 10, 15}, {0, 4, 5, 11, 14}, {0, 5, 10, 11, 14}, {0, 5, 10, 11, 15},
	{0, 5, 10, 14, 15}, {0, 5, 11, 14, 15}, {1, 4, 5, 10, 15}, {1, 4, 5, 11, 14},
	{1, 4, 10, 11, 14}, {1, 4, 10, 11, 15}, {1, 4, 10, 14, 15}, {1, 4, 11, 14, 15},
	{2, 3, 6, 8, 13}, {2, 3, 6, 9, 12}, {2, 3, 7, 8, 13}, {2, 3, 7, 9, 12},
	{2, 6, 7, 8, 13}, {2, 6, 7, 9, 12}, {2, 7, 8, 9, 12}, {2, 7, 8, 9, 13},
	{2, 7, 8, 12, 13}, {2, 7, 9, 12, 13}, {3, 6, 7, 8, 13}, {3, 6, 7, 9, 12},
	{3, 6, 8, 9, 12}, {3, 6, 8, 9, 13}, {3, 6, 8, 12, 13}, {3, 6, 9, 12, 13},
}

// universalTemplates is how Templates was found: of the 4368 5-cell sets,
// in lexicographic order, those whose projection tells all 288 grids apart.
// It is not called, since the search takes some 5 ms of start-up and its
// result never changes; it stays as the derivation of Templates. Keep it
// when clearing unreachable code.
//
//lint:ignore U1000 kept on purpose, see above.
func universalTemplates() (ts [][5]uint8) {
	var c [5]uint8
	var pick func(k int, from uint8)
	pick = func(k int, from uint8) {
		if k == 5 {
			var seen [1024]bool
			n := 0
			for i := range Grids {
				w := project(&Grids[i], &c)
				if !seen[w] {
					seen[w] = true
					n++
				}
			}
			if n == len(Grids) {
				ts = append(ts, c)
			}
			return
		}
		for x := from; x < 16; x++ {
			c[k] = x
			pick(k+1, x+1)
		}
	}
	pick(0, 0)
	return ts
}

func project(g *Grid, t *[5]uint8) uint16 {
	return uint16(g[t[0]]) | uint16(g[t[1]])<<2 | uint16(g[t[2]])<<4 |
		uint16(g[t[3]])<<6 | uint16(g[t[4]])<<8
}

// Per-template tables shared by all codecs, so that a new epoch costs a
// few hundred table reads rather than recomputing projections.
var (
	projected [32][288]uint16  // grid index -> symbol
	nonGrid   [32][736]uint16  // symbols no grid projects to
	gridOf    [32][1024]uint16 // symbol -> grid index, or 288
)

func init() {
	for t := range Templates {
		for w := range gridOf[t] {
			gridOf[t][w], ranked[t][w] = 288, 288
		}
		for g := range Grids {
			w := project(&Grids[g], &Templates[t])
			projected[t][g] = w
			gridOf[t][w] = uint16(g)
		}
		n, r := 0, uint16(0)
		for w, g := range gridOf[t] {
			if g == 288 {
				nonGrid[t][n] = uint16(w)
				n++
			} else {
				rankOf[t][g], ranked[t][r] = r, g
				r++
			}
		}
	}
}

// Dir is a direction of a session.
type Dir uint8

const (
	Up   Dir = iota // client to server
	Down            // server to client
)

// Keys are the session keys of the two directions. Each direction's grid
// mapping is keyed by its own key; the up key also keys the template draws
// both directions share, so an up codec needs only the up key.
type Keys struct{ Up, Down []byte }

func (k Keys) of(d Dir) []byte {
	if d == Up {
		return k.Up
	}
	return k.Down
}

// mapping returns direction d's byte -> grid index mapping: its first 256
// entries carry bytes, the last 32 are spare grids.
func (k Keys) mapping(d Dir, label string) (grid [288]uint16) {
	for i, g := range NewStream(k.of(d), label+[...]string{" up", " down"}[d]).Perm(288) {
		grid[i] = uint16(g)
	}
	return grid
}

// templates draws template pairs: up = Intn(32), then
// down = (up + 1 + Intn(31)) mod 32, so the two always differ.
type templates struct {
	s   *Stream
	dir Dir
}

func (t templates) next() int {
	up := t.s.Intn(32)
	down := (up + 1 + t.s.Intn(31)) % 32
	if t.dir == Up {
		return up
	}
	return down
}

func (k Keys) templates(d Dir, label string) templates {
	return templates{NewStream(k.Up, label+" templates"), d}
}

// PackedEncoder encodes one direction. It is not safe for concurrent use.
type PackedEncoder struct {
	grid   [288]uint16
	ts     templates
	layout Layout
	enc    [256]uint16 // byte -> symbol
	pool   [768]uint16 // padding symbols
	pads   int         // of pool in use
	left   int         // symbols left in the epoch
	r      rng
	pd     padder
}

// NewPackedEncoder returns the encoder of direction d in layout l. It adds
// paddingRate pads per data symbol on average; the rate is clamped to
// [0, 1].
func NewPackedEncoder(k Keys, d Dir, l Layout, paddingRate float64) *PackedEncoder {
	e := &PackedEncoder{grid: k.mapping(d, "tsudoku packed"), ts: k.templates(d, "tsudoku packed"), layout: l}
	var x uint64
	e.r, x = newRNG().next()
	e.pd = newPadder(paddingRate, x)
	e.rotate()
	return e
}

func (e *PackedEncoder) rotate() {
	t := e.ts.next()
	sym := e.layout.symbols(t)
	for b, g := range e.grid[:256] {
		e.enc[b] = sym[g]
	}
	n := copy(e.pool[:], e.layout.nonGrid(t))
	for i, g := range e.grid[256:] {
		e.pool[n+i] = sym[g]
	}
	e.pads = n + 32
	e.left = EpochSymbols
}

// Append encodes p after dst. The output always ends on a whole group, so
// every call is self-contained on the wire.
func (e *PackedEncoder) Append(dst, p []byte) []byte { return e.append(dst, p, 0) }

// AppendBlurred is Append followed by a run of 0 to 255 padding symbols,
// uniformly at random: the length of a short write on the wire then says
// little about its content, and lengths that repeat in the plaintext
// (pings, window updates, a TLS handshake inside) no longer repeat on the
// wire. An empty p adds nothing, not even padding.
func (e *PackedEncoder) AppendBlurred(dst, p []byte) []byte {
	if len(p) == 0 {
		return dst
	}
	var x uint64
	e.r, x = e.r.next()
	return e.append(dst, p, int(x>>56))
}

// append encodes p after dst, then at least tail pads.
func (e *PackedEncoder) append(dst, p []byte, tail int) []byte {
	// Pads due in a call are at most rate x len(p) + 3 (credit carried in
	// plus the -1 floor), and alignment adds at most 3; 8 spare bytes let
	// each group be stored with one 64-bit write.
	n := len(p) + tail + int(int64(len(p))*e.pd.rate>>16) + 6
	w := len(dst)
	dst = slices.Grow(dst, (n+3)/4*5+8)
	buf := dst[:cap(dst)]
	for e.pd.rate == 0 && len(p) >= 4 { // no padding: whole groups straight from p, an epoch at a time
		k := min(len(p), e.left) &^ 3
		w += e.layout.encode(buf[w:], p[:k], &e.enc)
		p = p[k:]
		if e.left -= k; e.left == 0 {
			e.rotate()
		}
	}
	var sym [chunk]uint16
	pd, r, enc, l := e.pd, e.r, &e.enc, e.layout // in locals, so that they stay in registers
	for len(p) > 0 || tail > 0 {
		// A pass fills at most limit symbols, so that neither chunk nor
		// epoch boundaries are crossed. Pads go first, each where it falls
		// due among the next n data bytes, noting how many precede each;
		// then each data byte goes to its index shifted past those pads,
		// without a branch. After the last data byte, pads run until the
		// tail is spent and the group is whole.
		limit := min(chunk, e.left)
		var before [chunk]uint8
		n, m, at := 0, 0, 0 // data bytes and pads in the pass; data passed
		for {
			n = min(len(p), limit-m)
			k := at + min(pd.gap(), n-at)
			if k >= n && !(n == len(p) && ((n+m)%4 != 0 || tail > 0 && n+m < limit)) {
				break // no pad due within the pass, and none owed at its end
			}
			if k == n {
				tail-- // a pad after the data
			}
			pd, at = pd.passed(k-at), k
			var x uint64
			r, x = r.next()
			pd = pd.spent(x)
			// k+m < limit <= chunk: the masks only drop bounds checks.
			sym[(k+m)&(chunk-1)] = e.pool[(x&0xffffffff)*uint64(e.pads)>>32]
			before[k&(chunk-1)]++ // before[n] may wrap: no data byte reads it
			m++
		}
		pd = pd.passed(n - at)
		shift := 0
		for j, b := range p[:n] {
			shift += int(before[j&(chunk-1)])
			sym[(j+shift)&(chunk-1)] = enc[b]
		}
		p = p[n:]
		w += l.pack(buf[w:], sym[:n+m])
		if e.left -= n + m; e.left == 0 {
			e.rotate()
		}
	}
	e.pd, e.r = pd, r
	return dst[:w]
}

// chunk is how many symbols Append stages before packing them into groups:
// a power of two dividing EpochSymbols.
const chunk = 256

// ErrGroup reports bytes that are not a group of the layout.
var ErrGroup = errors.New("sudoku: malformed group")

// PackedDecoder decodes one direction. It is not safe for concurrent use.
type PackedDecoder struct {
	grid   [288]uint16
	ts     templates
	layout Layout
	dec    [1024]int16 // symbol -> byte, or -1 for padding
	left   int
}

// NewPackedDecoder returns the decoder of direction d in layout l.
func NewPackedDecoder(k Keys, d Dir, l Layout) *PackedDecoder {
	dc := &PackedDecoder{grid: k.mapping(d, "tsudoku packed"), ts: k.templates(d, "tsudoku packed"), layout: l}
	dc.rotate()
	return dc
}

func (d *PackedDecoder) rotate() {
	t := d.ts.next()
	for i := range d.dec {
		d.dec[i] = -1
	}
	sym := d.layout.symbols(t)
	for b, g := range d.grid[:256] {
		d.dec[sym[g]] = int16(b)
	}
	d.left = EpochSymbols
}

// Decode decodes the whole groups of src (len(src) must be a multiple of 5)
// into dst and returns the number of bytes written, or ErrGroup at the
// first group not of the layout. dst may be src itself: output never
// overtakes input, so decoding in place needs no extra buffer.
func (d *PackedDecoder) Decode(dst, src []byte) (int, error) {
	// Each layout has a loop of its own, as the encoders do.
	if d.layout == Dense {
		return d.decodeDense(dst, src), nil
	}
	return d.decodeLow(dst, src)
}

// decodeDense is Decode for Dense groups, which are all valid.
func (d *PackedDecoder) decodeDense(dst, src []byte) int {
	dec, left, j := &d.dec, d.left, 0
	for ; len(src) >= 5; src = src[5:] {
		x := le40(src)
		o := dst[j : j+4 : j+4]
		// Padding decodes to -1: write anyway, advance only on data.
		v := dec[x&1023]
		o[0] = byte(v)
		n := 1 + int(v>>15)
		v = dec[x>>10&1023]
		o[n&3] = byte(v)
		n += 1 + int(v>>15)
		v = dec[x>>20&1023]
		o[n&3] = byte(v)
		n += 1 + int(v>>15)
		v = dec[x>>30&1023]
		o[n&3] = byte(v)
		j += n + 1 + int(v>>15)
		if left -= 4; left == 0 {
			d.rotate()
			left = EpochSymbols
		}
	}
	d.left = left
	return j
}

// decodeLow is Decode for LowEntropy groups. Its loop is decodeDense's but
// for how a group is read, and that a group may fail.
func (d *PackedDecoder) decodeLow(dst, src []byte) (int, error) {
	dec, left, j := &d.dec, d.left, 0
	for ; len(src) >= 5; src = src[5:] {
		s0, s1, s2, s3, ok := ranks(number(src))
		if !ok {
			d.left = left
			return j, ErrGroup
		}
		o := dst[j : j+4 : j+4]
		v := dec[s0&1023]
		o[0] = byte(v)
		n := 1 + int(v>>15)
		v = dec[s1&1023]
		o[n&3] = byte(v)
		n += 1 + int(v>>15)
		v = dec[s2&1023]
		o[n&3] = byte(v)
		n += 1 + int(v>>15)
		v = dec[s3&1023]
		o[n&3] = byte(v)
		j += n + 1 + int(v>>15)
		if left -= 4; left == 0 {
			d.rotate()
			left = EpochSymbols
		}
	}
	d.left = left
	return j, nil
}
