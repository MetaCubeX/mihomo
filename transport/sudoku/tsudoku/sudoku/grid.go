// Package sudoku implements the 4x4 sudoku codecs of tsudoku: the ASCII
// codec used by the handshake and the packed 5-hint codec used by the data
// plane. See docs/protocol.md for the normative description.
package sudoku

import "github.com/metacubex/mihomo/transport/sudoku/internal/grid"

// A Grid is a solved 4x4 sudoku; cell i (row i/4, column i%4) holds 0..3.
type Grid = grid.Grid

// Grids lists all 288 solved grids in canonical order.
var Grids = grid.All
