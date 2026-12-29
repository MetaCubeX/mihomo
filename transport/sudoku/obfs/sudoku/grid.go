package sudoku

import "github.com/metacubex/mihomo/transport/sudoku/internal/grid"

// Grid represents a 4x4 sudoku grid, with values 1..4
type Grid [16]uint8

// GenerateAllGrids generates all valid 4x4 Sudoku grids
func GenerateAllGrids() []Grid {
	grids := make([]Grid, len(grid.All))
	for i, g := range grid.All {
		for c, v := range g {
			grids[i][c] = v + 1
		}
	}
	return grids
}
