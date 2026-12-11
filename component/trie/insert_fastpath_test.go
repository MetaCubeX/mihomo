package trie

import (
	"os"
	"strings"
	"testing"

	"github.com/metacubex/mihomo/common/utils"
)

// legacyInsertKeys reproduces the pre-optimization Insert using
// ValidAndSplitDomain + joinDomain + utils.Reverse, so the fast path can be
// checked byte-for-byte against it.
func legacyInsertKeys(domain string) ([]string, error) {
	parts, err := ValidAndSplitDomain(domain)
	if err != nil {
		return nil, err
	}
	insert := func(p []string) string {
		if p[0] == dotWildcard {
			p[0] = complexWildcard
		}
		return utils.Reverse(joinDomain(p))
	}
	if parts[0] == complexWildcard {
		return []string{insert(parts[1:]), insert(parts)}, nil
	}
	return []string{insert(parts)}, nil
}

// fastInsertKeys is the new path's key list for the same pattern.
func fastInsertKeys(domain string) ([]string, error) {
	var scratch []byte
	first, second, hasSecond, err := validAndReverseDomain(domain, &scratch)
	if err != nil {
		return nil, err
	}
	if hasSecond {
		return []string{second, first}, nil
	}
	return []string{first}, nil
}

// TestInsertFastPathEquivalence proves the fast path produces the same keys
// (and the same error behavior) as the legacy implementation across a corpus,
// plus targeted edge cases including unicode and wildcards.
func TestInsertFastPathEquivalence(t *testing.T) {
	patterns := []string{
		"example.com", ".example.com", "+.example.com", "*.example.com",
		"*", "*.test.google.com", ".test.*.google.com", "+.test.*.google.com",
		"Mijia Cloud", "mijia cloud", "例子.中国", "*.测试.example",
		"Example.COM", "WWW.Example.com", "a.b.c.d.example",
		"a..b", "a.com.", " example.com", "example.com ", "", "+", "+.",
		"cn", "www.baidu.*", "stun.*.*", "*.*.qq.com", "*.",
	}

	data, corpusErr := os.ReadFile("/tmp/opencode/mrs-bench/assets/ChinaMax.list")
	if corpusErr == nil {
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || line[0] == '#' {
				continue
			}
			f := strings.Split(line, ",")
			if len(f) < 2 {
				continue
			}
			switch f[0] {
			case "DOMAIN":
				patterns = append(patterns, f[1])
			case "DOMAIN-SUFFIX":
				patterns = append(patterns, "+."+f[1])
			}
		}
	}

	for _, p := range patterns {
		want, wantErr := legacyInsertKeys(p)
		got, gotErr := fastInsertKeys(p)
		if (wantErr == nil) != (gotErr == nil) {
			t.Fatalf("pattern %q: error mismatch legacy=%v fast=%v", p, wantErr, gotErr)
		}
		if wantErr != nil {
			continue
		}
		if len(want) != len(got) {
			t.Fatalf("pattern %q: key count legacy=%d fast=%d (%v vs %v)", p, len(want), len(got), want, got)
		}
		for i := range want {
			if want[i] != got[i] {
				t.Fatalf("pattern %q: key[%d] legacy=%q fast=%q", p, i, want[i], got[i])
			}
		}
	}
	t.Logf("verified %d patterns", len(patterns))
}
