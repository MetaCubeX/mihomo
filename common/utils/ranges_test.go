package utils

import (
	"github.com/stretchr/testify/assert"
	"testing"
)

func TestUnsignedRangesOverflow(t *testing.T) {
	t.Parallel()
	_, err := NewUnsignedRanges[uint16]("0,1-65535")
	assert.NoError(t, err)
	for _, input := range []string{"65536", "1-65536", "65537-65538"} {
		_, err := NewUnsignedRanges[uint16](input)
		assert.Error(t, err, input)
	}
}

func TestMergeRanges(t *testing.T) {
	t.Parallel()
	for _, testRange := range []struct {
		ranges   IntRanges[uint16]
		expected IntRanges[uint16]
	}{
		{
			ranges: IntRanges[uint16]{
				NewRange[uint16](0, 1),
				NewRange[uint16](1, 2),
			},
			expected: IntRanges[uint16]{
				NewRange[uint16](0, 2),
			},
		},
		{
			ranges: IntRanges[uint16]{
				NewRange[uint16](0, 3),
				NewRange[uint16](5, 7),
				NewRange[uint16](8, 9),
				NewRange[uint16](10, 10),
			},
			expected: IntRanges[uint16]{
				NewRange[uint16](0, 3),
				NewRange[uint16](5, 10),
			},
		},
		{
			ranges: IntRanges[uint16]{
				NewRange[uint16](1, 3),
				NewRange[uint16](2, 6),
				NewRange[uint16](8, 10),
				NewRange[uint16](15, 18),
			},
			expected: IntRanges[uint16]{
				NewRange[uint16](1, 6),
				NewRange[uint16](8, 10),
				NewRange[uint16](15, 18),
			},
		},
		{
			ranges: IntRanges[uint16]{
				NewRange[uint16](1, 3),
				NewRange[uint16](2, 7),
				NewRange[uint16](2, 6),
			},
			expected: IntRanges[uint16]{
				NewRange[uint16](1, 7),
			},
		},
		{
			ranges: IntRanges[uint16]{
				NewRange[uint16](1, 3),
				NewRange[uint16](2, 6),
				NewRange[uint16](2, 7),
			},
			expected: IntRanges[uint16]{
				NewRange[uint16](1, 7),
			},
		},
		{
			ranges: IntRanges[uint16]{
				NewRange[uint16](1, 3),
				NewRange[uint16](2, 65535),
				NewRange[uint16](2, 7),
				NewRange[uint16](3, 16),
			},
			expected: IntRanges[uint16]{
				NewRange[uint16](1, 65535),
			},
		},
	} {
		assert.Equal(t, testRange.expected, testRange.ranges.Merge())
	}
}

func TestNewUnsignedRangesOutOfRange(t *testing.T) {
	t.Parallel()
	for _, s := range []string{
		"65536",
		"70000",
		"80-65536",
		"65536-80",
		"443/65537",
	} {
		_, err := NewUnsignedRanges[uint16](s)
		assert.Error(t, err, s)
	}

	for _, s := range []string{"256", "300", "0-256"} {
		_, err := NewUnsignedRanges[uint8](s)
		assert.Error(t, err, s)
	}

	ranges, err := NewUnsignedRanges[uint16]("0-65535")
	assert.NoError(t, err)
	assert.Equal(t, IntRanges[uint16]{NewRange[uint16](0, 65535)}, ranges)

	ranges8, err := NewUnsignedRanges[uint8]("255")
	assert.NoError(t, err)
	assert.Equal(t, IntRanges[uint8]{NewRange[uint8](255, 255)}, ranges8)
}

func TestNewSignedRangesOutOfRange(t *testing.T) {
	t.Parallel()
	_, err := NewSignedRanges[int8]("128")
	assert.Error(t, err)

	ranges, err := NewSignedRanges[int8]("127")
	assert.NoError(t, err)
	assert.Equal(t, IntRanges[int8]{NewRange[int8](127, 127)}, ranges)
}
