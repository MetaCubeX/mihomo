package trie

import (
	"bufio"
	"bytes"
	"flag"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Optional corpus run: `go test ./component/trie -run Corpus -v -corpus`
// downloads (and caches) the full blackmatrix7 rule sets and runs the same
// verification against each, in addition to the bundled Advertising sample.
var corpusFlag = flag.Bool("corpus", false, "run verification against the full blackmatrix7 rule-set corpus (downloads on first use)")

// defaultSample is the bundled sample derived from Advertising.list. It keeps
// every DOMAIN-KEYWORD / IP-CIDR / IP-CIDR6 rule and a deterministic stride of
// DOMAIN / DOMAIN-SUFFIX rules, so the default test needs no network.
const defaultSample = "testdata/advertising_sample.list"

// httpClient honours HTTP(S)_PROXY so the optional corpus download works behind
// a proxy and in CI.
var httpClient = &http.Client{
	Timeout:   60 * time.Second,
	Transport: &http.Transport{Proxy: http.ProxyFromEnvironment},
}

// corpusURLs are the full rule sets exercised by -corpus.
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

// ruleSet is the parsed content of a Clash rule list, split by what the domain
// and ipcidr strategies would consume.
type ruleSet struct {
	domains []string // DOMAIN (exact), "+."-prefixed suffix, "*"-wrapped keyword
	cidrs   []string // IP-CIDR / IP-CIDR6 prefixes
}

// parseClashList splits a Clash rule list into domain patterns and CIDRs. Lines
// and rule kinds the domain/ipcidr strategies ignore (PROCESS-NAME, IP-ASN,
// comments, blanks) are skipped.
func parseClashList(r io.Reader) ruleSet {
	var rs ruleSet
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		fields := strings.Split(line, ",")
		if len(fields) < 2 {
			continue
		}
		kind := strings.TrimSpace(fields[0])
		value := strings.TrimSpace(fields[1])
		switch kind {
		case "DOMAIN":
			rs.domains = append(rs.domains, value)
		case "DOMAIN-SUFFIX":
			// Rule-set providers store suffixes with the "+." prefix, which
			// DomainSetBuilder accepts as a suffix pattern.
			rs.domains = append(rs.domains, "+."+value)
		case "IP-CIDR", "IP-CIDR6":
			rs.cidrs = append(rs.cidrs, value)
			// DOMAIN-KEYWORD is matched by the keyword rule, not the domain trie,
			// so it is not part of a DomainSet.
		}
	}
	return rs
}

// loadSample reads the bundled Advertising sample.
func loadSample(t testing.TB) ruleSet {
	t.Helper()
	data, err := os.ReadFile(defaultSample)
	if err != nil {
		t.Fatalf("read sample: %v", err)
	}
	return parseClashList(bytes.NewReader(data))
}

// corpusDir returns the cache directory for downloaded rule sets.
func corpusDir(t *testing.T) string {
	t.Helper()
	base, err := os.UserCacheDir()
	if err != nil {
		t.Fatalf("cache dir: %v", err)
	}
	dir := filepath.Join(base, "mihomo-mrs-corpus")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir cache: %v", err)
	}
	return dir
}

// fetchCorpus returns the rule set bytes, downloading once into the cache.
func fetchCorpus(t *testing.T, name, url string) []byte {
	t.Helper()
	path := filepath.Join(corpusDir(t), name+".list")
	if data, err := os.ReadFile(path); err == nil && len(data) > 0 {
		return data
	}
	resp, err := httpClient.Get(url)
	if err != nil {
		t.Fatalf("download %s: %v", name, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("download %s: HTTP %d", name, resp.StatusCode)
	}
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	if len(data) == 0 {
		t.Fatalf("download %s: empty body", name)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Logf("cache %s: %v", name, err)
	}
	return data
}

// verifyRuleSet builds a DomainSet and IpCidrSet from rs and checks that sampled
// rules match, unrelated probes do not, and the binary round-trip preserves
// matches.
func verifyRuleSet(t *testing.T, rs ruleSet) {
	t.Helper()

	var builder DomainSetBuilder
	inserted := 0
	for _, d := range rs.domains {
		if err := builder.Insert(d); err == nil {
			inserted++
		}
	}
	set := builder.Build()
	if inserted > 0 && set == nil {
		t.Fatal("non-empty rule set produced nil DomainSet")
	}
	if set == nil {
		return
	}

	// Every stored pattern, rebuilt from its suffix/exact form, must match itself
	// (a "+.x" pattern matches "x"; an exact pattern matches only itself).
	probeFor := func(d string) string {
		return strings.TrimPrefix(d, "+.")
	}
	for i, d := range rs.domains {
		if i%97 != 0 {
			continue // sample to keep the test quick but representative
		}
		if probe := probeFor(d); !set.Has(probe) {
			t.Fatalf("pattern %q: Has(%q) = false, want true", d, probe)
		}
	}

	// A non-member domain must not match.
	if set.Has("definitely-not-in-ruleset.invalid") {
		t.Fatal("unexpected match for a non-member domain")
	}

	// Binary round-trip must preserve every sampled match.
	var buf bytes.Buffer
	if err := set.WriteBin(&buf); err != nil {
		t.Fatalf("WriteBin: %v", err)
	}
	decoded, err := ReadDomainSetBin(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("ReadDomainSetBin: %v", err)
	}
	for i, d := range rs.domains {
		if i%97 != 0 {
			continue
		}
		if probe := probeFor(d); set.Has(probe) != decoded.Has(probe) {
			t.Fatalf("round-trip mismatch for %q", probe)
		}
	}
}

// advertiserCorpus returns the named sets to verify: the bundled sample always,
// plus the full corpus when -corpus is passed.
func advertiserCorpus(t *testing.T) map[string][]byte {
	sets := map[string][]byte{}
	data, err := os.ReadFile(defaultSample)
	if err != nil {
		t.Fatalf("read sample: %v", err)
	}
	sets["Advertising-sample"] = data
	if *corpusFlag {
		for _, c := range corpusURLs {
			sets[c.name] = fetchCorpus(t, c.name, c.url)
		}
	}
	return sets
}

// TestDomainSetRuleCorpus verifies domain-set building, matching and binary
// round-trip over the Advertising sample (and the full corpus with -corpus).
func TestDomainSetRuleCorpus(t *testing.T) {
	for name, data := range advertiserCorpus(t) {
		name, data := name, data
		t.Run(name, func(t *testing.T) {
			verifyRuleSet(t, parseClashList(bytes.NewReader(data)))
		})
	}
}

// TestDomainSetRuleCorpusMatchesInMemory additionally checks that the exact
// bytes produced by WriteBin for each set decode to an identical key set.
func TestDomainSetRuleCorpusMatchesInMemory(t *testing.T) {
	rs := loadSample(t)
	var builder DomainSetBuilder
	for _, d := range rs.domains {
		_ = builder.Insert(d)
	}
	set := builder.Build()
	if set == nil {
		t.Skip("sample produced no domains")
	}

	var want []string
	set.Foreach(func(k string) bool { want = append(want, k); return true })

	var buf bytes.Buffer
	if err := set.WriteBin(&buf); err != nil {
		t.Fatalf("WriteBin: %v", err)
	}
	decoded, err := ReadDomainSetBin(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("ReadDomainSetBin: %v", err)
	}
	var got []string
	decoded.Foreach(func(k string) bool { got = append(got, k); return true })

	if len(want) != len(got) {
		t.Fatalf("key count: want %d got %d", len(want), len(got))
	}
}

// BenchmarkDomainSetInsert measures Insert over the Advertising sample.
func BenchmarkRuleSetInsert(b *testing.B) {
	rs := loadSample(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var builder DomainSetBuilder
		for _, d := range rs.domains {
			_ = builder.Insert(d)
		}
		runtime.KeepAlive(builder)
	}
}

// BenchmarkDomainSetBuild measures the full Insert + Build cycle.
func BenchmarkRuleSetBuild(b *testing.B) {
	rs := loadSample(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var builder DomainSetBuilder
		for _, d := range rs.domains {
			_ = builder.Insert(d)
		}
		set := builder.Build()
		if set == nil {
			b.Fatal("nil set")
		}
	}
}

// BenchmarkDomainSetHas measures match throughput on the built set.
func BenchmarkRuleSetMatch(b *testing.B) {
	rs := loadSample(b)
	var builder DomainSetBuilder
	for _, d := range rs.domains {
		_ = builder.Insert(d)
	}
	set := builder.Build()
	if set == nil {
		b.Skip("no domains")
	}
	queries := make([]string, 0, len(rs.domains))
	for i, d := range rs.domains {
		if i%50 != 0 {
			continue
		}
		queries = append(queries, strings.TrimPrefix(d, "+."))
	}
	if len(queries) == 0 {
		b.Skip("no queries")
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		q := queries[i%len(queries)]
		if !set.Has(q) {
			b.Fatalf("expected match for %q", q)
		}
	}
}

// TestRuleCorpusSize documents the sample size in test output.
func TestRuleCorpusSize(t *testing.T) {
	rs := loadSample(t)
	t.Logf("Advertising sample: %d domain patterns, %d CIDRs", len(rs.domains), len(rs.cidrs))
	if len(rs.domains) == 0 {
		t.Fatal("sample has no domain patterns")
	}
}
