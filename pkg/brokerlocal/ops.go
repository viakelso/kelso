package brokerlocal

import (
	"slices"
	"strings"
)

// ValidOpID reports whether s is an op id: two or more dot-separated segments of lower-case letters, digits, "_"
// and "-", each starting with a letter ("github.issue.get", "mcp-remote.jira.search").
func ValidOpID(s string) bool {
	segs := strings.Split(s, ".")
	if len(segs) < 2 {
		return false
	}
	for _, seg := range segs {
		if !validSegment(seg) {
			return false
		}
	}
	return true
}

func validSegment(seg string) bool {
	if seg == "" || len(seg) > 64 || seg[0] < 'a' || seg[0] > 'z' {
		return false
	}
	for i := 1; i < len(seg); i++ {
		c := seg[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// ValidOpPattern reports whether p is an op pattern of the ceiling: "*", an op id, or one or more segments
// followed by ".*" ("github.*", "github.issue.*"). No other glob forms exist.
func ValidOpPattern(p string) bool {
	if p == "*" {
		return true
	}
	if prefix, ok := strings.CutSuffix(p, ".*"); ok {
		for _, seg := range strings.Split(prefix, ".") {
			if !validSegment(seg) {
				return false
			}
		}
		return true
	}
	return ValidOpID(p)
}

// PatternCovers reports whether pattern a covers pattern (or op id) b: everything b matches, a matches too.
// Patterns match whole dot-separated segments: "a.b.*" covers "a.b.c" and "a.b.x.*" but not "a.bc" or "a.b";
// "*" covers everything. Both arguments must be valid patterns.
func PatternCovers(a, b string) bool {
	if a == "*" || a == b {
		return true
	}
	if b == "*" {
		return false
	}
	prefix, ok := strings.CutSuffix(a, "*") // keeps the trailing "."
	return ok && strings.HasPrefix(b, prefix)
}

// OpsAllow reports whether some pattern in patterns covers the op id (ceiling check, 06 Verification order step 6).
// The op id is compared without its "@version" suffix; invalid patterns never match.
func OpsAllow(patterns []string, op string) bool {
	if id, _, ok := strings.Cut(op, "@"); ok {
		op = id
	}
	if !ValidOpID(op) {
		return false
	}
	for _, p := range patterns {
		if ValidOpPattern(p) && PatternCovers(p, op) {
			return true
		}
	}
	return false
}

// opsNarrowing reports whether every pattern of next is covered by some pattern of prev.
func opsNarrowing(prev, next []string) bool {
	for _, n := range next {
		if !ValidOpPattern(n) {
			return false
		}
		covered := false
		for _, p := range prev {
			if ValidOpPattern(p) && PatternCovers(p, n) {
				covered = true
				break
			}
		}
		if !covered {
			return false
		}
	}
	return true
}

// ClipOps is the pairwise intersection of two pattern lists (06 Object formats, Clipping): for each pair where
// one pattern covers the other, keep the narrower one; then drop duplicates and patterns covered by another kept
// pattern. The result is sorted and never nil. Invalid patterns contribute nothing.
func ClipOps(proposal, limit []string) []string {
	var kept []string
	for _, p := range proposal {
		if !ValidOpPattern(p) {
			continue
		}
		for _, c := range limit {
			if !ValidOpPattern(c) {
				continue
			}
			switch {
			case PatternCovers(c, p):
				kept = append(kept, p)
			case PatternCovers(p, c):
				kept = append(kept, c)
			}
		}
	}
	return minimalPatterns(kept)
}

// minimalPatterns sorts, removes duplicates and drops patterns covered by another pattern in the list.
func minimalPatterns(ps []string) []string {
	slices.Sort(ps)
	ps = slices.Compact(ps)
	out := make([]string, 0, len(ps))
	for i, p := range ps {
		redundant := false
		for j, q := range ps {
			if i != j && PatternCovers(q, p) {
				redundant = true
				break
			}
		}
		if !redundant {
			out = append(out, p)
		}
	}
	return out
}
