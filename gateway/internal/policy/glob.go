package policy

import (
	"errors"
	"strings"
	"unicode/utf8"
)

// maxPattern bounds a glob pattern's length; maxGlobInput bounds the text a glob is matched against. Longer input
// never matches (it fails closed for allow rules and is reported by the matcher for restrictive ones).
const (
	maxPattern   = 256
	maxGlobInput = 8192
)

// globKind selects how '*' treats a separator.
type globKind int

const (
	// globID: '*' matches any run of characters, dots included ("github.*" matches "github.issue.create"). Used for
	// op ids, MCP servers and tools, GraphQL roots and constraint op globs.
	globID globKind = iota
	// globPath: '*' matches within one path segment, '**' across segments ("/repos/*/issues" does not match
	// "/repos/a/b/issues"; "/repos/**" does). Used for HTTP paths.
	globPath
)

// glob is a compiled pattern. Matching simulates the pattern as an automaton over its token positions, so it takes
// O(len(pattern) × len(input)) time and never backtracks exponentially.
type glob struct {
	src  string
	toks []globTok
}

type globTok struct {
	star  bool // '*' or '**'
	cross bool // the star also crosses '/' (always for globID)
	lit   byte
}

var errBadGlob = errors.New("invalid glob")

// compileGlob checks and compiles a pattern. Patterns are non-empty valid UTF-8, at most maxPattern bytes, without
// control characters; "***" is refused as ambiguous. Matching is bytewise.
func compileGlob(p string, kind globKind) (glob, error) {
	if p == "" || len(p) > maxPattern || strings.Contains(p, "***") || !utf8.ValidString(p) {
		return glob{}, errBadGlob
	}
	g := glob{src: p}
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c < 0x20 || c == 0x7f {
			return glob{}, errBadGlob
		}
		if c != '*' {
			g.toks = append(g.toks, globTok{lit: c})
			continue
		}
		double := i+1 < len(p) && p[i+1] == '*'
		if double {
			i++
		}
		cross := kind == globID || double
		// Adjacent stars collapse into the widest one.
		if n := len(g.toks); n > 0 && g.toks[n-1].star {
			g.toks[n-1].cross = g.toks[n-1].cross || cross
			continue
		}
		g.toks = append(g.toks, globTok{star: true, cross: cross})
	}
	return g, nil
}

// literal reports whether the pattern has no wildcard.
func (g glob) literal() bool { return !strings.Contains(g.src, "*") }

// match reports whether s matches the whole pattern.
func (g glob) match(s string) bool {
	if len(s) > maxGlobInput {
		return false
	}
	if g.literal() {
		return s == g.src
	}
	n := len(g.toks)
	cur := make([]bool, n+1)
	next := make([]bool, n+1)
	cur[0] = true
	closeStars(g.toks, cur)
	for i := 0; i < len(s); i++ {
		c := s[i]
		clear(next)
		alive := false
		for j := 0; j < n; j++ {
			if !cur[j] {
				continue
			}
			t := g.toks[j]
			switch {
			case t.star:
				if t.cross || c != '/' {
					next[j] = true
					alive = true
				}
			case t.lit == c:
				next[j+1] = true
				alive = true
			}
		}
		if !alive {
			return false
		}
		closeStars(g.toks, next)
		cur, next = next, cur
	}
	return cur[n]
}

// closeStars adds the epsilon moves: a star may match the empty string.
func closeStars(toks []globTok, set []bool) {
	for j := 0; j < len(toks); j++ {
		if set[j] && toks[j].star {
			set[j+1] = true
		}
	}
}

// globs is a list of patterns; it matches when any pattern does.
type globs []glob

func compileGlobs(ps []string, kind globKind) (globs, error) {
	out := make(globs, 0, len(ps))
	for _, p := range ps {
		g, err := compileGlob(p, kind)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, nil
}

func (gs globs) match(s string) bool {
	for _, g := range gs {
		if g.match(s) {
			return true
		}
	}
	return false
}
