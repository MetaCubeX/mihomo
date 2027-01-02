package provider

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"

	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/klauspost/compress/zstd"
)

// mrsHeader decompresses an MRS payload (the whole file is a zstd stream) and
// inspects its fixed prefix: 4-byte magic, 1-byte behavior, int64 count, and
// the int64 length of the reserved extra field. It assumes the payload is valid
// (callers get it from ConvertToMrs).
func mrsHeader(t *testing.T, payload []byte) (behavior byte, count int64, extra int64) {
	t.Helper()
	r, err := zstd.NewReader(bytes.NewReader(payload))
	require.NoError(t, err)
	defer r.Close()

	raw, err := io.ReadAll(r)
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(raw), 4+1+8+8)

	assert.Equal(t, MrsMagicBytes[:], raw[:4], "magic bytes")
	behavior = raw[4]
	count = int64(binary.BigEndian.Uint64(raw[5:]))
	extra = int64(binary.BigEndian.Uint64(raw[13:]))
	return
}

// TestConvertToMrsDomain round-trips a domain rule list through MRS and back,
// checking the container header and that the exported text preserves matches.
func TestConvertToMrsDomain(t *testing.T) {
	src := []byte("example.com\n.example.com\nexample.net\n*.cdn.test\n+.github.com\n")

	var mrs bytes.Buffer
	require.NoError(t, ConvertToMrs(src, P.Domain, P.TextRule, &mrs))

	behavior, count, extra := mrsHeader(t, mrs.Bytes())
	assert.Equal(t, P.Domain.Byte(), behavior)
	assert.Positive(t, count)
	assert.Zero(t, extra)

	// Export back to text (MrsRule -> TextRule path in ConvertToMrs).
	var text bytes.Buffer
	require.NoError(t, ConvertToMrs(mrs.Bytes(), P.Domain, P.MrsRule, &text))

	lines := splitNonEmpty(text.String())
	// "example.com" and ".example.com" collapse into the single "+." rule.
	assert.Contains(t, lines, "+.example.com")
	assert.NotContains(t, lines, "example.com")
	assert.Contains(t, lines, "example.net")
	assert.Contains(t, lines, "*.cdn.test")

	// Load the exported text and check match semantics survive the trip.
	strategy := NewDomainStrategy()
	for _, line := range lines {
		strategy.Insert(line)
	}
	strategy.FinishInsert()
	matches := func(host string) bool {
		return strategy.Match(&C.Metadata{Host: host}, C.RuleMatchHelper{})
	}
	assert.True(t, matches("example.com"))
	assert.True(t, matches("www.example.com"))
	assert.True(t, matches("x.cdn.test"))
	assert.False(t, matches("www.example.net"))
}

// TestConvertToMrsIPCidr round-trips a CIDR list through MRS.
func TestConvertToMrsIPCidr(t *testing.T) {
	src := []byte("10.0.0.0/8\n192.168.0.0/16\nfd00::/8\n")

	var mrs bytes.Buffer
	require.NoError(t, ConvertToMrs(src, P.IPCIDR, P.TextRule, &mrs))

	behavior, count, extra := mrsHeader(t, mrs.Bytes())
	assert.Equal(t, P.IPCIDR.Byte(), behavior)
	assert.Equal(t, int64(3), count)
	assert.Zero(t, extra)

	var text bytes.Buffer
	require.NoError(t, ConvertToMrs(mrs.Bytes(), P.IPCIDR, P.MrsRule, &text))
	lines := splitNonEmpty(text.String())
	assert.ElementsMatch(t, []string{"10.0.0.0/8", "192.168.0.0/16", "fd00::/8"}, lines)
}

// TestConvertToMrsInvalid covers the guards ConvertToMrs enforces.
func TestConvertToMrsInvalid(t *testing.T) {
	var buf bytes.Buffer

	// Empty rule list is rejected.
	assert.Error(t, ConvertToMrs([]byte("\n# only comments\n"), P.Domain, P.TextRule, &buf))

	// Wrong behavior tag in an MRS payload is rejected on reparse.
	good := bytes.NewBuffer(nil)
	require.NoError(t, ConvertToMrs([]byte("example.com\n"), P.Domain, P.TextRule, good))
	assert.Error(t, ConvertToMrs(good.Bytes(), P.IPCIDR, P.MrsRule, &buf))

	// Corrupt magic is rejected.
	bad := append([]byte(nil), good.Bytes()...)
	bad[0] = 'X'
	assert.Error(t, ConvertToMrs(bad, P.Domain, P.MrsRule, &buf))
}

// TestConvertToMrsDeterministic ensures encoding the same input twice yields
// byte-identical payloads (the MRS format must be canonical so cached files can
// be diffed / content-addressed).
func TestConvertToMrsDeterministic(t *testing.T) {
	src := []byte(".example.com\nexample.net\n*.test.org\n+.github.io\n")

	var a, b bytes.Buffer
	require.NoError(t, ConvertToMrs(src, P.Domain, P.TextRule, &a))
	require.NoError(t, ConvertToMrs(src, P.Domain, P.TextRule, &b))
	assert.Equal(t, a.Bytes(), b.Bytes(), "same input must encode identically")

	// MRS -> TextRule (DumpMrs) is a text export, not a re-encode.
	var text bytes.Buffer
	require.NoError(t, ConvertToMrs(a.Bytes(), P.Domain, P.MrsRule, &text))

	// Re-encoding that exported text must reproduce the original MRS bytes:
	// the canonical key order makes this round trip stable.
	var c bytes.Buffer
	require.NoError(t, ConvertToMrs(text.Bytes(), P.Domain, P.TextRule, &c))
	assert.Equal(t, a.Bytes(), c.Bytes(), "text round trip must be stable")
}

func splitNonEmpty(s string) []string {
	var out []string
	for _, line := range bytes.Split([]byte(s), []byte("\n")) {
		if len(bytes.TrimSpace(line)) > 0 {
			out = append(out, string(bytes.TrimSpace(line)))
		}
	}
	return out
}
