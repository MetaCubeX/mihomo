package trie

// Package succinct provides several succinct data types.
// Modify from https://github.com/openacid/succinct/blob/d4684c35d123f7528b14e03c24327231723db704/sskv.go

import (
	"fmt"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/metacubex/mihomo/common/utils"
	"github.com/openacid/low/bitmap"
	"golang.org/x/exp/slices"
)

const (
	complexWildcardByte = byte('+')
	wildcardByte        = byte('*')
	domainStepByte      = byte('.')
)

type DomainSet struct {
	leaves, labelBitmap []uint64
	labels              []byte
	ranks, selects      []int32
}

type qElt struct{ s, e int }

// DomainSetBuilder incrementally collects domain patterns for a DomainSet.
// Its zero value is ready to use.
type DomainSetBuilder struct {
	keys []string
	// scratch is a reusable byte buffer for building each internal key. It
	// avoids a fresh strings.Builder allocation per Insert; profiling showed
	// that allocation dominated Insert on large rule sets.
	scratch []byte
}

// Insert validates and adds a domain pattern to the builder. It accepts the
// same domain syntax as [DomainTrie.Insert].
//
// It uses a single-pass fast path that validates the pattern and writes the
// reversed internal key without allocating the intermediate []string from
// ValidAndSplitDomain. The key bytes are built in a reused scratch buffer, so
// only the final key string is allocated. The result is byte-identical to the
// legacy path; see TestInsertFastPathEquivalence.
func (b *DomainSetBuilder) Insert(domain string) error {
	first, second, hasSecond, err := validAndReverseDomain(domain, &b.scratch)
	if err != nil {
		return err
	}
	if hasSecond {
		b.keys = append(b.keys, second)
	}
	b.keys = append(b.keys, first)
	return nil
}

// Grow reserves capacity for n internal keys. When the caller knows roughly how
// many patterns will be inserted, pre-growing avoids the repeated slice
// re-allocation (and copying) that incremental appends cause; profiling showed
// this growth dominated Insert's allocations on large rule sets. n is a hint:
// inserting more keys is safe and simply re-grows.
func (b *DomainSetBuilder) Grow(n int) {
	if n > cap(b.keys) {
		keys := make([]string, len(b.keys), n)
		copy(keys, b.keys)
		b.keys = keys
	}
}

// validAndReverseDomain validates a domain pattern and returns its internal
// reversed keys directly. For a "+."-prefixed multi-label pattern it returns
// two keys: the suffix-only key (as if the leading "+" were dropped) in
// `second`, and the full key in `first`. For every other pattern only `first`
// is set and `hasSecond` is false.
//
// The validation rules and output match
// utils.Reverse(joinDomain(parts)) computed from ValidAndSplitDomain(domain),
// except that it avoids splitting into a []string.
//
// scratch is reused for building each key's bytes; it may grow and the caller
// keeps it for the next call.
func validAndReverseDomain(domain string, scratch *[]byte) (first, second string, hasSecond bool, err error) {
	originalDomain := domain
	if domain == "" {
		return "", "", false, invalidDomainError(originalDomain, "domain is empty")
	}
	if domain[len(domain)-1] == domainStepByte {
		return "", "", false, invalidDomainError(originalDomain, "trailing dot is not allowed")
	}
	if r, _ := utf8.DecodeRuneInString(domain); unicode.IsSpace(r) {
		return "", "", false, invalidDomainError(originalDomain, "leading whitespace is not allowed")
	}
	if r, _ := utf8.DecodeLastRuneInString(domain); unicode.IsSpace(r) {
		return "", "", false, invalidDomainError(originalDomain, "trailing whitespace is not allowed")
	}

	// Lowercase once; every downstream comparison and output uses this form.
	lower := strings.ToLower(domain)

	// First pass: segment boundaries and structural validation, mirroring the
	// []string split checks in ValidAndSplitDomain.
	//
	// Almost all domains have at most eight labels; keeping the boundaries in a
	// stack array avoids the per-call heap allocation of a growing slice
	// (validAndReverseDomain was ~12% of allocation in profiling). Longer
	// patterns fall back to a heap slice.
	const stackSegs = 8
	var fixed [stackSegs][2]int
	bounds := fixed[:0]
	start := 0
	for i := 0; i <= len(lower); i++ {
		if i < len(lower) && lower[i] != domainStepByte {
			continue
		}
		bounds = append(bounds, [2]int{start, i})
		start = i + 1
	}
	n := len(bounds)
	if n == 1 {
		if bounds[0][0] == bounds[0][1] {
			return "", "", false, invalidDomainError(originalDomain, "domain is empty")
		}
	} else {
		for i := 1; i < n; i++ {
			if bounds[i][0] == bounds[i][1] {
				return "", "", false, invalidDomainError(originalDomain, fmt.Sprintf("label %d is empty", i+1))
			}
		}
	}

	segment := func(i int) string { return lower[bounds[i][0]:bounds[i][1]] }

	// Wildcard placement validation, matching ValidAndSplitDomain exactly. The
	// vast majority of rules contain no wildcard at all, so skip the per-segment
	// scans unless a wildcard byte actually occurs anywhere in the pattern.
	if strings.IndexByte(lower, complexWildcardByte) >= 0 || strings.IndexByte(lower, wildcardByte) >= 0 {
		for i := 0; i < n; i++ {
			part := segment(i)
			if strings.IndexByte(part, complexWildcardByte) >= 0 {
				switch {
				case part != complexWildcard:
					return "", "", false, invalidDomainError(originalDomain, fmt.Sprintf("%q wildcard must occupy the entire label %d", complexWildcard, i+1))
				case i != 0:
					return "", "", false, invalidDomainError(originalDomain, fmt.Sprintf("%q wildcard is only allowed in the first label", complexWildcard))
				case n == 1:
					return "", "", false, invalidDomainError(originalDomain, fmt.Sprintf("%q wildcard must be followed by another label", complexWildcard))
				}
			}
			if p := strings.IndexByte(part, wildcardByte); p >= 0 && part != wildcard {
				return "", "", false, invalidDomainError(originalDomain, fmt.Sprintf("%q wildcard must occupy the entire label %d", wildcard, i+1))
			}
		}
	}

	// Only an explicit leading "+" inserts the pattern twice (with and without
	// the leading segment). Capture that before the dot-wildcard rewrite below.
	leaderIsPlus := segment(0) == complexWildcard && n > 1
	ascii := isASCII(lower)
	if leaderIsPlus {
		second = string(appendReverseSegs((*scratch)[:0], lower, bounds[1:], ascii))
		hasSecond = true
	}

	// Match insert(): a dot-wildcard first label becomes the "+" marker. Encode
	// that by replacing the first segment's byte range with a -1 sentinel.
	if segment(0) == dotWildcard {
		bounds[0][0] = -1 // sentinel: emit a literal '+' for this label
	}

	buf := appendReverseSegs((*scratch)[:0], lower, bounds, ascii)
	*scratch = buf
	first = string(buf)
	return first, second, hasSecond, nil
}

// appendReverseSegs appends the reversal of the given segments joined by '.'
// to dst, with a leading sentinel segment (start == -1) emitted as a literal
// '+'. It returns the extended slice. Equivalent output to
// utils.Reverse(joinDomain(parts)). ascii reports whether lower is pure ASCII
// and is computed once by the caller.
//
// Writing into a caller-owned dst (the builder's scratch buffer) avoids the
// per-call strings.Builder allocation that profiling showed dominated Insert.
//
// When every byte is ASCII, reversal by rune and by byte coincide, so the fast
// byte path is used; it avoids the per-rune decode/encode that is expensive on
// some backends (notably wasm). Non-ASCII input keeps the rune-wise path so
// multibyte sequences are never split.
func appendReverseSegs(dst []byte, lower string, bounds [][2]int, ascii bool) []byte {
	for i := len(bounds) - 1; i >= 0; i-- {
		if i != len(bounds)-1 {
			dst = append(dst, domainStepByte)
		}
		b := bounds[i]
		if b[0] < 0 {
			dst = append(dst, complexWildcardByte)
			continue
		}
		if ascii {
			for j := b[1] - 1; j >= b[0]; j-- {
				dst = append(dst, lower[j])
			}
			continue
		}
		seg := lower[b[0]:b[1]]
		for j := len(seg); j > 0; {
			r, w := utf8.DecodeLastRuneInString(seg[:j])
			dst = utf8.AppendRune(dst, r)
			j -= w
		}
	}
	return dst
}

// isASCII reports whether s contains only bytes below utf8.RuneSelf.
func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// IsEmpty reports whether the builder contains any domain paths.
func (b *DomainSetBuilder) IsEmpty() bool {
	return b == nil || len(b.keys) == 0
}

// Reset discards all domains accumulated by the builder.
func (b *DomainSetBuilder) Reset() {
	b.keys = nil
}

// Build consumes the accumulated domains and creates an immutable DomainSet.
// The builder can be reused after Build returns.
func (b *DomainSetBuilder) Build() *DomainSet {
	if b == nil {
		return nil
	}
	keys := b.keys
	b.keys = nil
	return buildDomainSet(keys, nil)
}

// NewDomainSet creates a new *DomainSet struct, from a DomainTrie.
func (t *DomainTrie[T]) NewDomainSet() *DomainSet {
	keys := make([]string, 0)
	t.Foreach(func(domain string, _ T) bool {
		if domain[0] == domainStepByte {
			// Suffix-only patterns need an explicit '+' wildcard marker in
			// the internal key; a leading dot alone is only a label separator.
			domain = complexWildcard + domain
		}
		keys = append(keys, utils.Reverse(domain))
		return true
	})
	return buildDomainSet(keys, nil)
}

func buildDomainSet(keys []string, onTerminal func(string)) *DomainSet {
	if len(keys) == 0 {
		return nil
	}
	// ensure that the same prefix is continuous
	// and according to the ascending sequence of length
	sort.Strings(keys)
	// The construction loop below consumes only one terminal key per node, so a
	// duplicate would be indexed past its end and panic.
	keys = slices.Compact(keys)

	ss := &DomainSet{}
	lIdx := 0

	nodeID := 0
	queue := make([]qElt, 1, len(keys))
	queue[0] = qElt{0, len(keys)}
	next := make([]qElt, 0, len(keys))
	for col := 0; len(queue) > 0; col++ {
		for _, elt := range queue {
			if col == len(keys[elt.s]) {
				if onTerminal != nil {
					onTerminal(keys[elt.s])
				}
				elt.s++
				// a leaf node
				setBit(&ss.leaves, nodeID, 1)
			}

			for j := elt.s; j < elt.e; {
				frm := j
				for ; j < elt.e && keys[j][col] == keys[frm][col]; j++ {
				}
				next = append(next, qElt{frm, j})
				ss.labels = append(ss.labels, keys[frm][col])
				setBit(&ss.labelBitmap, lIdx, 0)
				lIdx++
			}
			setBit(&ss.labelBitmap, lIdx, 1)
			lIdx++
			nodeID++
		}
		queue, next = next, queue[:0]
	}

	ss.init()
	return ss
}

// Has query for a key and return whether it presents in the DomainSet.
func (ss *DomainSet) Has(key string) bool {
	if ss == nil {
		return false
	}
	for i := 0; i < len(key); i++ {
		if key[i] >= utf8.RuneSelf {
			// The set is built with rune-wise reversal, which only matches
			// byte-wise reversal for ASCII. Normalize the same way and
			// byte-reverse so revLowerAt below observes it unchanged.
			key = byteReverse(strings.ToLower(utils.Reverse(key)))
			break
		}
	}
	// no more labels in this node
	// skip character matching
	// go to next level
	nodeId, bmIdx := 0, 0
	type wildcardCursor struct {
		bmIdx, index int
	}
	stack := make([]wildcardCursor, 0)
	for i := 0; i < len(key); i++ {
	RESTART:
		c := revLowerAt(key, i)
		for ; ; bmIdx++ {
			if getBit(ss.labelBitmap, bmIdx) != 0 {
				for len(stack) > 0 {
					cursor := stack[len(stack)-1]
					stack = stack[0 : len(stack)-1]
					// back wildcard and find next node
					nextNodeId := countZeros(ss.labelBitmap, ss.ranks, cursor.bmIdx+1)
					j := cursor.index
					for ; j < len(key) && revLowerAt(key, j) != domainStepByte; j++ {
					}
					if j == len(key) {
						if getBit(ss.leaves, nextNodeId) != 0 {
							// The wildcard consumed the rest of the key and reached a
							// terminal node, so this branch matches.
							return true
						}
						// Otherwise, this node is not terminal and this wildcard branch
						// has no input left for child edges. Try any remaining saved wildcards.
						continue
					}
					nextBmIdx := selectIthOne(ss.labelBitmap, ss.ranks, ss.selects, nextNodeId-1) + 1
					for ; getBit(ss.labelBitmap, nextBmIdx) == 0; nextBmIdx++ {
						if ss.labels[nextBmIdx-nextNodeId] == domainStepByte {
							bmIdx = nextBmIdx
							nodeId = nextNodeId
							i = j
							goto RESTART
						}
					}
				}
				return false
			}
			// handle wildcard for domain
			if ss.labels[bmIdx-nodeId] == complexWildcardByte {
				return true
			} else if ss.labels[bmIdx-nodeId] == wildcardByte {
				cursor := wildcardCursor{}
				cursor.bmIdx = bmIdx
				cursor.index = i
				stack = append(stack, cursor)
			} else if ss.labels[bmIdx-nodeId] == c {
				break
			}
		}
		nodeId = bmIdx - nodeId + 1 // countZeros(ss.labelBitmap, ss.ranks, bmIdx+1)
		if i == len(key)-1 {
			if getBit(ss.leaves, nodeId) != 0 {
				// All input is consumed at a terminal node, so the key matches.
				return true
			}
			if len(stack) == 0 {
				// No input remains for this non-terminal node's child edges.
				// With no saved wildcard branches left, the key cannot match.
				return false
			}
			bmIdx = selectIthOne(ss.labelBitmap, ss.ranks, ss.selects, nodeId)
			goto RESTART
		}
		bmIdx = selectIthOne(ss.labelBitmap, ss.ranks, ss.selects, nodeId-1) + 1
	}

	return getBit(ss.leaves, nodeId) != 0

}

// revLowerAt returns the i-th byte of key read back to front, lowercased for
// ASCII. It lets Has walk the reversed key without materializing it.
func revLowerAt(key string, i int) byte {
	c := key[len(key)-1-i]
	if c >= 'A' && c <= 'Z' {
		c += 'a' - 'A'
	}
	return c
}

func byteReverse(s string) string {
	buf := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		buf[i] = s[len(s)-1-i]
	}
	return string(buf)
}

func (ss *DomainSet) keys(f func(key string, nodeId int) bool) {
	var currentKey []byte
	var traverse func(int, int) bool
	traverse = func(nodeId, bmIdx int) bool {
		if getBit(ss.leaves, nodeId) != 0 {
			if !f(string(currentKey), nodeId) {
				return false
			}
		}

		for ; ; bmIdx++ {
			if getBit(ss.labelBitmap, bmIdx) != 0 {
				return true
			}
			nextLabel := ss.labels[bmIdx-nodeId]
			currentKey = append(currentKey, nextLabel)
			nextNodeId := bmIdx - nodeId + 1 // countZeros(ss.labelBitmap, ss.ranks, bmIdx+1)
			nextBmIdx := selectIthOne(ss.labelBitmap, ss.ranks, ss.selects, nextNodeId-1) + 1
			if !traverse(nextNodeId, nextBmIdx) {
				return false
			}
			currentKey = currentKey[:len(currentKey)-1]
		}
	}

	traverse(0, 0)
	return
}

// Foreach iterates over the stored domain patterns in unspecified order.
// Patterns use lowercase labels, "*" for a single-label wildcard, and a leading
// "." for subdomain-only matching. Exact and suffix-only patterns are separate
// entries; "+." shorthand is not emitted. Each pattern can be passed to
// DomainSetBuilder.Insert independently to reproduce the set.
func (ss *DomainSet) Foreach(f func(key string) bool) {
	ss.keys(func(key string, _ int) bool {
		// Internal keys are reversed, with a trailing '+' for suffix wildcards.
		// Removing that marker leaves the leading-dot syntax after reversal.
		return f(utils.Reverse(strings.TrimSuffix(key, complexWildcard)))
	})
}

// MatchDomain implements C.DomainMatcher
func (ss *DomainSet) MatchDomain(domain string) bool {
	return ss.Has(domain)
}

func setBit(bm *[]uint64, i int, v int) {
	for i>>6 >= len(*bm) {
		*bm = append(*bm, 0)
	}
	(*bm)[i>>6] |= uint64(v) << uint(i&63)
}

func getBit(bm []uint64, i int) uint64 {
	return bm[i>>6] & (1 << uint(i&63))
}

// init builds pre-calculated cache to speed up rank() and select()
func (ss *DomainSet) init() {
	ss.selects, ss.ranks = bitmap.IndexSelect32R64(ss.labelBitmap)
}

// countZeros counts the number of "0" in a bitmap before the i-th bit(excluding
// the i-th bit) on behalf of rank index.
// E.g.:
//
//	countZeros("010010", 4) == 3
//	//          012345
func countZeros(bm []uint64, ranks []int32, i int) int {
	a, _ := bitmap.Rank64(bm, ranks, int32(i))
	return i - int(a)
}

// selectIthOne returns the index of the i-th "1" in a bitmap, on behalf of rank
// and select indexes.
// E.g.:
//
//	selectIthOne("010010", 1) == 4
//	//            012345
func selectIthOne(bm []uint64, ranks, selects []int32, i int) int {
	a, _ := bitmap.Select32R64(bm, selects, ranks, int32(i))
	return int(a)
}
