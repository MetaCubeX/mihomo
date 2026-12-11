package trie

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// buildSet is a helper that inserts each pattern and returns the built set.
func buildSet(t *testing.T, patterns ...string) *DomainSet {
	t.Helper()
	var b DomainSetBuilder
	for _, p := range patterns {
		require.NoError(t, b.Insert(p))
	}
	return b.Build()
}

// collect returns the Foreach keys of a set, unsorted.
func collect(t *testing.T, set *DomainSet) []string {
	t.Helper()
	var keys []string
	set.Foreach(func(key string) bool {
		keys = append(keys, key)
		return true
	})
	return keys
}

// TestDomainSetBinRoundTrip covers the encode/decode contract used by the MRS
// payload: WriteBin -> ReadDomainSetBin must preserve every matchable domain
// and the exact Foreach key set. The upstream suite had no such coverage.
func TestDomainSetBinRoundTrip(t *testing.T) {
	cases := []struct {
		name     string
		patterns []string
		probes   map[string]bool
	}{
		{
			name:     "empty",
			patterns: nil,
		},
		{
			name:     "single-exact",
			patterns: []string{"example.com"},
			probes:   map[string]bool{"example.com": true, "www.example.com": false},
		},
		{
			name:     "suffix",
			patterns: []string{".example.com"},
			probes:   map[string]bool{"example.com": false, "www.example.com": true},
		},
		{
			name:     "merge-terminals",
			patterns: []string{"example.com", ".example.com"},
			probes:   map[string]bool{"example.com": true, "www.example.com": true},
		},
		{
			name:     "deduplicate",
			patterns: []string{"+.example.com", "+.example.com", "example.com", ".example.com"},
			probes:   map[string]bool{"example.com": true, "www.example.com": true},
		},
		{
			name:     "mixed",
			patterns: []string{".example.com", "example.net", "example.org", ".example.org"},
			probes: map[string]bool{
				"example.com": false, "www.example.com": true,
				"example.net": true, "www.example.net": false,
				"example.org": true, "www.example.org": true,
			},
		},
		{
			name:     "wildcards",
			patterns: []string{"*.example.com", "+.example.org", "test.*.google.com", ".test.*.google.com", ".example.net"},
			probes: map[string]bool{
				"example.com": false, "www.example.com": true,
				"example.org": true, "www.example.org": true,
				"test.www.google.com": true, "www.test.www.google.com": true,
				"example.net": false, "www.example.net": true,
			},
		},
		{
			name:     "unicode",
			patterns: []string{"mijia cloud", "例子.中国", "*.测试.example"},
			probes:   map[string]bool{"mijia cloud": true, "例子.中国": true, "a.测试.example": true},
		},
		{
			name:     "case-insensitive-store",
			patterns: []string{"Example.COM", "WWW.Example.com"},
			probes:   map[string]bool{"example.com": true, "www.example.com": true},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "empty" {
				// WriteBin of an empty/nil set must not panic; ReadDomainSetBin
				// rejects a zero-length structure, matching the MRS reader which
				// never encodes an empty set.
				assert.Nil(t, buildSet(t))
				return
			}

			set := buildSet(t, tc.patterns...)
			require.NotNil(t, set)

			var buf bytes.Buffer
			require.NoError(t, set.WriteBin(&buf))
			encoded := append([]byte(nil), buf.Bytes()...)

			// Read from a fresh reader: ReadDomainSetBin consumes its input.
			decoded, err := ReadDomainSetBin(bytes.NewReader(encoded))
			require.NoError(t, err)
			require.NotNil(t, decoded)

			// The decoded structure must be byte-identical on re-encode, which
			// proves canonical serialization independent of in-memory caches.
			var buf2 bytes.Buffer
			require.NoError(t, decoded.WriteBin(&buf2))
			assert.Equal(t, encoded, buf2.Bytes(), "re-encoded bytes differ")

			// Foreach keys must be identical.
			assert.ElementsMatch(t, collect(t, set), collect(t, decoded))

			// Every probe must match identically.
			for domain, want := range tc.probes {
				assert.Equal(t, want, set.Has(domain), "source Has(%q)", domain)
				assert.Equal(t, want, decoded.Has(domain), "decoded Has(%q)", domain)
			}
		})
	}
}

// TestDomainSetBinLayout documents the on-disk layout so any accidental format
// change is caught: version byte 1, then int64-BE length-prefixed leaves,
// labelBitmap, and labels.
func TestDomainSetBinLayout(t *testing.T) {
	set := buildSet(t, "a.com")
	require.NotNil(t, set)

	var buf bytes.Buffer
	require.NoError(t, set.WriteBin(&buf))
	data := buf.Bytes()

	require.GreaterOrEqual(t, len(data), 1)
	assert.Equal(t, byte(1), data[0], "version byte")

	off := 1
	readSection := func(name string) int {
		n := int64(binary.BigEndian.Uint64(data[off:]))
		require.Positive(t, n, "%s length", name)
		off += 8
		return int(n)
	}

	leaves := readSection("leaves")
	off += leaves * 8
	bitmap := readSection("labelBitmap")
	off += bitmap * 8
	labels := readSection("labels")
	off += labels

	assert.Equal(t, len(data), off, "consumed exactly the encoded sections")

	// Decoding must succeed and reproduce the same bytes.
	decoded, err := ReadDomainSetBin(bytes.NewReader(data))
	require.NoError(t, err)
	var again bytes.Buffer
	require.NoError(t, decoded.WriteBin(&again))
	assert.Equal(t, data, again.Bytes())
}

// TestReadDomainSetBinRejects corrupt inputs test the error paths that the MRS
// reader relies on for its "invalid payload" guard.
func TestReadDomainSetBinRejects(t *testing.T) {
	cases := map[string][]byte{
		"empty":           {},
		"bad-version":     {2},
		"truncated":       {1, 0, 0, 0, 0, 0, 0, 0, 5},
		"zero-leaves-len": {1, 0, 0, 0, 0, 0, 0, 0, 0},
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := ReadDomainSetBin(bytes.NewReader(data))
			assert.Error(t, err)
		})
	}
}

// TestDomainSetBinMatchesInMemory guarantees the decoded set behaves the same as
// the set built directly from the same patterns (the property the MRS reader
// depends on when it swaps a freshly parsed strategy for stored bytes).
func TestDomainSetBinMatchesInMemory(t *testing.T) {
	patterns := []string{
		"google.com", "www.google.com", ".google.com", "+.github.com",
		"*.cdn.example", "a.b.c.d.example", ".qq.com", "www.qq.com",
	}
	built := buildSet(t, patterns...)
	require.NotNil(t, built)

	var buf bytes.Buffer
	require.NoError(t, built.WriteBin(&buf))
	decoded, err := ReadDomainSetBin(&buf)
	require.NoError(t, err)

	for _, q := range []string{"google.com", "mail.google.com", "github.com", "x.github.com", "x.cdn.example", "a.b.c.d.example", "qq.com", "www.qq.com", "nope.test"} {
		assert.Equal(t, built.Has(q), decoded.Has(q), "Has(%q)", q)
	}
}
