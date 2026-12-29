// Package grid enumerates the solved 4x4 sudoku grids that both versions of
// the sudoku protocol encode bytes as.
package grid

// A Grid is a solved 4x4 sudoku; cell i (row i/4, column i%4) holds 0..3.
type Grid [16]uint8

// All lists all 288 solved grids in canonical order: depth-first search over
// cells 0..15, trying values 0..3 in ascending order. Both versions put this
// order on the wire, so it must not change. Read only.
var All = enumerate()

func enumerate() []Grid {
	out := make([]Grid, 0, 288)
	var g Grid
	var fill func(i int)
	fill = func(i int) {
		if i == 16 {
			out = append(out, g)
			return
		}
		for v := uint8(0); v < 4; v++ {
			if fits(&g, i, v) {
				g[i] = v
				fill(i + 1)
			}
		}
	}
	fill(0)
	return out
}

// fits reports whether v may go in cell i given cells 0..i-1.
func fits(g *Grid, i int, v uint8) bool {
	r, c := i/4, i%4
	for k := 0; k < i; k++ {
		kr, kc := k/4, k%4
		if g[k] == v && (kr == r || kc == c || (kr/2 == r/2 && kc/2 == c/2)) {
			return false
		}
	}
	return true
}
