package cidr

import (
	"bufio"
	"bytes"
	"flag"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// -corpus runs the CIDR verification against the full blackmatrix7 rule-set
// corpus (downloaded and cached on first use), in addition to the bundled
// Advertising sample.
var corpusFlag = flag.Bool("corpus", false, "verify CIDR handling against the full blackmatrix7 corpus (downloads on first use)")

const defaultSample = "testdata/advertising_sample.list"

// httpClient honours HTTP(S)_PROXY so the optional corpus download works behind
// a proxy and in CI.
var httpClient = &http.Client{
	Timeout:   60 * time.Second,
	Transport: &http.Transport{Proxy: http.ProxyFromEnvironment},
}

var corpusURLs = []struct{ name, url string }{
	{"Cloudflarecn", "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/Cloudflarecn/Cloudflarecn.list"},
	{"ChinaMax", "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/ChinaMax/ChinaMax.list"},
	{"Cloudflare", "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/Cloudflare/Cloudflare.list"},
	{"Global", "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/Global/Global.list"},
	{"GlobalMedia", "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/GlobalMedia/GlobalMedia.list"},
	{"GitHub", "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/GitHub/GitHub.list"},
	{"Docker", "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/Docker/Docker.list"},
	{"Dropbox", "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/Dropbox/Dropbox.list"},
	{"GoogleDrive", "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/GoogleDrive/GoogleDrive.list"},
	{"OneDrive", "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/OneDrive/OneDrive.list"},
	{"Speedtest", "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/Speedtest/Speedtest.list"},
	{"Netflix", "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/Netflix/Netflix.list"},
	{"Threads", "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/Threads/Threads.list"},
	{"TikTok", "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/TikTok/TikTok.list"},
	{"YouTube", "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/YouTube/YouTube.list"},
	{"Anthropic", "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/Anthropic/Anthropic.list"},
	{"Claude", "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/Claude/Claude.list"},
	{"Copilot", "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/Copilot/Copilot.list"},
	{"Gemini", "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/Gemini/Gemini.list"},
	{"OpenAI", "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/OpenAI/OpenAI.list"},
	{"Advertising", "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/Advertising/Advertising.list"},
	{"Google", "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/Google/Google.list"},
}

// parseCIDRs extracts IP-CIDR / IP-CIDR6 prefixes from a Clash rule list.
func parseCIDRs(r io.Reader) []string {
	var out []string
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, ",")
		if len(f) < 2 {
			continue
		}
		switch strings.TrimSpace(f[0]) {
		case "IP-CIDR", "IP-CIDR6":
			out = append(out, strings.TrimSpace(f[1]))
		}
	}
	return out
}

func corpusDir(t *testing.T) string {
	t.Helper()
	base, err := os.UserCacheDir()
	if err != nil {
		t.Fatalf("cache dir: %v", err)
	}
	dir := filepath.Join(base, "mihomo-mrs-corpus")
	require.NoError(t, os.MkdirAll(dir, 0o755))
	return dir
}

func fetchCorpus(t *testing.T, name, url string) []byte {
	t.Helper()
	path := filepath.Join(corpusDir(t), name+".list")
	if data, err := os.ReadFile(path); err == nil && len(data) > 0 {
		return data
	}
	resp, err := httpClient.Get(url)
	require.NoError(t, err, "download %s", name)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode, "download %s", name)
	data, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.NotEmpty(t, data, "download %s", name)
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Logf("cache %s: %v", name, err)
	}
	return data
}

// verifyCIDRs builds an IpCidrSet, checks the "first IP in each prefix" matches,
// a far-away IP misses, and the binary round-trip preserves containment.
func verifyCIDRs(t *testing.T, cidrs []string) {
	t.Helper()
	set := NewIpCidrSet()
	added := 0
	for _, c := range cidrs {
		if err := set.AddIpCidrForString(c); err == nil {
			added++
		}
	}
	if added == 0 {
		return
	}
	require.NoError(t, set.Merge())

	var buf bytes.Buffer
	require.NoError(t, set.WriteBin(&buf))
	decoded, err := ReadIpCidrSet(bytes.NewReader(buf.Bytes()))
	require.NoError(t, err)

	// ReadIpCidrSet normalises IPv4-mapped IPv6 to plain IPv4, so probe the
	// unmapped first address of each prefix: the decoded set must contain it.
	checked := 0
	for i, c := range cidrs {
		if i%7 != 0 {
			continue
		}
		prefix, err := netip.ParsePrefix(c)
		if err != nil {
			continue
		}
		probe := prefix.Addr().Unmap()
		if !decoded.IsContain(probe) {
			t.Fatalf("prefix %q: decoded set does not contain %s", c, probe)
		}
		checked++
	}
	if checked == 0 {
		t.Fatal("no prefixes checked")
	}
	assert.False(t, decoded.IsContain(netip.MustParseAddr("203.0.113.250")), "non-member address matched")
}

// TestIpCidrSetUnmapsIPv4Mapped documents that an IPv4-mapped IPv6 prefix
// (::ffff:a.b.c.d) is stored as the equivalent IPv4 range by ReadIpCidrSet, so
// after a WriteBin/ReadIpCidrSet round-trip containment is expressed in IPv4
// terms. This mirrors the on-disk normalisation and is why the corpus test
// probes unmapped addresses across the round-trip.
func TestIpCidrSetUnmapsIPv4Mapped(t *testing.T) {
	set := NewIpCidrSet()
	require.NoError(t, set.AddIpCidrForString("::ffff:113.248.172.245/128"))
	require.NoError(t, set.Merge())

	var buf bytes.Buffer
	require.NoError(t, set.WriteBin(&buf))
	decoded, err := ReadIpCidrSet(bytes.NewReader(buf.Bytes()))
	require.NoError(t, err)

	v4 := netip.MustParseAddr("113.248.172.245")
	assert.True(t, decoded.IsContain(v4), "decoded set must contain the unmapped address")
}

// TestIpCidrSetBinMixedFamilies guards against the ordering regression where
// IPv4-mapped ranges, once unmapped on read, reinterleaved with plain ranges and
// left the set unsorted, so Contains (a binary search) missed entries. Every
// rule's first address must still be contained after a round-trip.
func TestIpCidrSetBinMixedFamilies(t *testing.T) {
	rules := []string{
		"::ffff:113.248.172.245/128",
		"239.254.201.15/32",
		"2409:8000::/20",
		"10.0.0.0/8",
		"::ffff:1.2.3.4/128",
		"fd00::/8",
	}
	set := NewIpCidrSet()
	for _, r := range rules {
		require.NoError(t, set.AddIpCidrForString(r))
	}
	require.NoError(t, set.Merge())

	var buf bytes.Buffer
	require.NoError(t, set.WriteBin(&buf))
	decoded, err := ReadIpCidrSet(bytes.NewReader(buf.Bytes()))
	require.NoError(t, err)

	for _, r := range rules {
		prefix := netip.MustParsePrefix(r)
		probe := prefix.Addr().Unmap()
		assert.True(t, decoded.IsContain(probe), "%s: decoded set must contain %s", r, probe)
	}
}

// TestIpCidrRuleCorpus verifies CIDR handling over the Advertising sample and,
// with -corpus, the full rule-set corpus.
func TestIpCidrRuleCorpus(t *testing.T) {
	sets := map[string][]byte{}
	data, err := os.ReadFile(defaultSample)
	require.NoError(t, err)
	sets["Advertising-sample"] = data
	if *corpusFlag {
		for _, c := range corpusURLs {
			sets[c.name] = fetchCorpus(t, c.name, c.url)
		}
	}

	for name, data := range sets {
		name, data := name, data
		t.Run(name, func(t *testing.T) {
			verifyCIDRs(t, parseCIDRs(bytes.NewReader(data)))
		})
	}
}

// BenchmarkIpCidrBuild measures AddIpCidrForString + Merge over the sample.
func BenchmarkIpCidrBuild(b *testing.B) {
	data, err := os.ReadFile(defaultSample)
	if err != nil {
		b.Fatal(err)
	}
	cidrs := parseCIDRs(bytes.NewReader(data))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		set := NewIpCidrSet()
		for _, c := range cidrs {
			_ = set.AddIpCidrForString(c)
		}
		_ = set.Merge()
		runtime.KeepAlive(set)
	}
}

// BenchmarkIpCidrWriteBin measures binary encoding of a merged set.
func BenchmarkIpCidrWriteBin(b *testing.B) {
	data, err := os.ReadFile(defaultSample)
	if err != nil {
		b.Fatal(err)
	}
	set := NewIpCidrSet()
	for _, c := range parseCIDRs(bytes.NewReader(data)) {
		_ = set.AddIpCidrForString(c)
	}
	if err := set.Merge(); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var buf bytes.Buffer
		if err := set.WriteBin(&buf); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkIpCidrReadBin measures binary decoding.
func BenchmarkIpCidrReadBin(b *testing.B) {
	data, err := os.ReadFile(defaultSample)
	if err != nil {
		b.Fatal(err)
	}
	set := NewIpCidrSet()
	for _, c := range parseCIDRs(bytes.NewReader(data)) {
		_ = set.AddIpCidrForString(c)
	}
	if err := set.Merge(); err != nil {
		b.Fatal(err)
	}
	var buf bytes.Buffer
	if err := set.WriteBin(&buf); err != nil {
		b.Fatal(err)
	}
	encoded := buf.Bytes()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := ReadIpCidrSet(bytes.NewReader(encoded)); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkIpCidrIsContain measures containment queries on a merged set.
func BenchmarkIpCidrIsContain(b *testing.B) {
	data, err := os.ReadFile(defaultSample)
	if err != nil {
		b.Fatal(err)
	}
	cidrs := parseCIDRs(bytes.NewReader(data))
	set := NewIpCidrSet()
	for _, c := range cidrs {
		_ = set.AddIpCidrForString(c)
	}
	if err := set.Merge(); err != nil {
		b.Fatal(err)
	}
	addrs := make([]netip.Addr, 0, len(cidrs))
	for _, c := range cidrs {
		if p, err := netip.ParsePrefix(c); err == nil {
			addrs = append(addrs, p.Addr())
		}
	}
	if len(addrs) == 0 {
		b.Skip("no prefixes")
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !set.IsContain(addrs[i%len(addrs)]) {
			b.Fatalf("expected containment for %s", addrs[i%len(addrs)])
		}
	}
}
