package cidr

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// cloneSet builds a set from cidrs without merging, to exercise the raw layout.
func cloneSet(t *testing.T, cidrs ...string) *IpCidrSet {
	t.Helper()
	set := NewIpCidrSet()
	for _, c := range cidrs {
		require.NoError(t, set.AddIpCidrForString(c))
	}
	return set
}

// TestIpCidrSetBinRoundTrip covers the MRS ipcidr payload contract:
// WriteBin -> ReadIpCidrSet must preserve containment and, after Merge, the
// canonical range list.
func TestIpCidrSetBinRoundTrip(t *testing.T) {
	cases := []struct {
		name    string
		cidrs   []string
		probes  map[string]bool
		doMerge bool
	}{
		{
			name:   "v4",
			cidrs:  []string{"149.154.160.0/20", "192.168.0.0/16"},
			probes: map[string]bool{"149.154.160.1": true, "149.160.0.1": false, "192.168.1.1": true, "10.0.0.1": false},
		},
		{
			name:   "v6",
			cidrs:  []string{"2409:8000::/20", "240e::/16"},
			probes: map[string]bool{"2409:8087:1e03:21::27": true, "240e:964:ea02:100:1800::71": true, "2001:db8::1": false},
		},
		{
			name:    "merged",
			cidrs:   []string{"2409:8000::/20", "2409:8000::/21", "2409:8000::/48"},
			doMerge: true,
			probes:  map[string]bool{"2409:8001::1": true, "240a::1": false},
		},
		{
			name:   "mixed-v4-v6",
			cidrs:  []string{"10.0.0.0/8", "fd00::/8"},
			probes: map[string]bool{"10.1.2.3": true, "fd00:1::1": true, "11.0.0.1": false},
		},
		{
			name:   "single-host",
			cidrs:  []string{"1.2.3.4/32", "::1/128"},
			probes: map[string]bool{"1.2.3.4": true, "1.2.3.5": false, "::1": true},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			set := cloneSet(t, tc.cidrs...)
			if tc.doMerge {
				require.NoError(t, set.Merge())
			}

			var buf bytes.Buffer
			require.NoError(t, set.WriteBin(&buf))
			encoded := append([]byte(nil), buf.Bytes()...)

			decoded, err := ReadIpCidrSet(bytes.NewReader(encoded))
			require.NoError(t, err)
			require.NotNil(t, decoded)

			// Re-encode must be byte-identical: the range list is canonical.
			var buf2 bytes.Buffer
			require.NoError(t, decoded.WriteBin(&buf2))
			assert.Equal(t, encoded, buf2.Bytes(), "re-encoded bytes differ")

			for ip, want := range tc.probes {
				addr := netip.MustParseAddr(ip)
				assert.Equal(t, want, set.IsContain(addr), "source IsContain(%s)", ip)
				assert.Equal(t, want, decoded.IsContain(addr), "decoded IsContain(%s)", ip)
			}
		})
	}
}

// TestIpCidrSetBinLayout documents the on-disk layout: version byte 1, an
// int64-BE range count, then count * (from[16] || to[16]).
func TestIpCidrSetBinLayout(t *testing.T) {
	set := cloneSet(t, "10.0.0.0/8", "192.168.0.0/16")
	require.NoError(t, set.Merge())

	var buf bytes.Buffer
	require.NoError(t, set.WriteBin(&buf))
	data := buf.Bytes()

	require.GreaterOrEqual(t, len(data), 1)
	assert.Equal(t, byte(1), data[0], "version byte")

	n := int64(binary.BigEndian.Uint64(data[1:]))
	require.Positive(t, n)
	assert.Equal(t, 1+8+int(n)*32, len(data), "one 32-byte from/to pair per range")

	decoded, err := ReadIpCidrSet(bytes.NewReader(data))
	require.NoError(t, err)
	var again bytes.Buffer
	require.NoError(t, decoded.WriteBin(&again))
	assert.Equal(t, data, again.Bytes())
}

// TestReadIpCidrSetRejects covers the error paths the MRS reader depends on.
func TestReadIpCidrSetRejects(t *testing.T) {
	cases := map[string][]byte{
		"empty":       {},
		"bad-version": {2},
		"truncated":   {1, 0, 0, 0, 0, 0, 0, 0, 2},
		"zero-count":  {1, 0, 0, 0, 0, 0, 0, 0, 0},
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := ReadIpCidrSet(bytes.NewReader(data))
			assert.Error(t, err)
		})
	}
}
