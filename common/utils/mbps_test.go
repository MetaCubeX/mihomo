package utils

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestStringToBps(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		input    string
		expected uint64
	}{
		{"", 0},
		{"100", 12_500_000},
		{"100 bps", 12},
		{"100 Bps", 100},
		{"100 Kbps", 12_500},
		{"100 kbps", 12_500},
		{"100 KBps", 100_000},
		{"100 kBps", 100_000},
		{"30 Mbps", 3_750_000},
		{"30 mbps", 3_750_000},
		{"30Mbps", 3_750_000},
		{"30 MBps", 30_000_000},
		{"30 mBps", 30_000_000},
		{"1 Gbps", 125_000_000},
		{"1 gbps", 125_000_000},
		{"1 Tbps", 125_000_000_000},
		{"1 tbps", 125_000_000_000},
		{"100 Mb", 0},
		{"100 xbps", 0},
		{"fast", 0},
	} {
		assert.Equal(t, tt.expected, StringToBps(tt.input), tt.input)
	}
}
