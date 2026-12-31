package literal

import (
	"fmt"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Patterns answers which of several patterns match a text, as regexp.MatchString does for each, with one pass for all of
// them. From each pattern it derives the strings that every match begins with, and tries the pattern only at those.
type Patterns struct {
	pats   []*pattern
	fold   bool // a pattern ignores case, so the strings are looked for in the folded text
	set    *Set
	owners [][]int // for each string of set, the patterns that can begin with it
}

type pattern struct {
	re *regexp.Regexp
	// first and later are the pattern anchored where a match would begin: at the start of the text, and after one more
	// character, so that an assertion at its beginning (\b, ^) sees what stands before it.
	first, later *regexp.Regexp
	word         bool // every match begins at a word boundary
}

// maxPrefixes and maxPrefix bound the strings derived from one pattern, in number and in bytes.
const (
	maxPrefixes = 256
	maxPrefix   = 16
)

// sparse is how many bytes of a text there must be for each place a pattern is tried at. Where its strings stand more
// densely, one run over the whole text costs less than many short ones, whatever the sender fills the text with.
const sparse = 64

// NewPatterns returns the set of res. It panics when a pattern can begin with anything (NewSet), since it can't be
// looked for by its beginning.
func NewPatterns(res ...*regexp.Regexp) *Patterns {
	p := &Patterns{}
	var lits []string
	for i, re := range res {
		tree, err := syntax.Parse(re.String(), syntax.Perl)
		if err != nil {
			panic(fmt.Sprintf("literal: %v", err)) //nolint:forbidigo // sets are made at start, from patterns in the code
		}
		p.fold = p.fold || folds(tree)
		p.pats = append(p.pats, &pattern{re: re, word: atWord(tree),
			first: regexp.MustCompile(`\A(?:` + re.String() + `)`), later: regexp.MustCompile(`\A(?s:.)(?:` + re.String() + `)`)})
		for _, l := range beginnings(tree) {
			k := slices.Index(lits, l)
			if k < 0 {
				k = len(lits)
				lits, p.owners = append(lits, l), append(p.owners, nil)
			}
			p.owners[k] = append(p.owners[k], i)
		}
	}
	if p.fold {
		for i, l := range lits {
			lits[i] = Fold(l)
		}
	}
	p.set = NewSet(lits)
	return p
}

// folds reports whether a part of re ignores case.
func folds(re *syntax.Regexp) bool {
	return re.Op == syntax.OpLiteral && re.Flags&syntax.FoldCase != 0 || slices.ContainsFunc(re.Sub, folds)
}

// Fold writes every letter in one case, so that texts a (?i) pattern doesn't tell apart become the same.
func Fold(s string) string { return strings.Map(foldRune, s) }

// foldRune is the lower case of the first of the characters that differ from r in case only: one for all of them.
func foldRune(r rune) rune {
	if r < utf8.RuneSelf {
		return unicode.ToLower(r)
	}
	least := r
	for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
		least = min(least, f)
	}
	return unicode.ToLower(least)
}

// foldSameLen is Fold for a text whose offsets must stay; ok is false when a character folds to one of another length.
func foldSameLen(s string) (string, bool) {
	i := 0
	for i < len(s) && s[i] < utf8.RuneSelf {
		i++
	}
	if i == len(s) {
		return strings.ToLower(s), true
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && n == 1 {
			b = append(b, s[i])
		} else {
			f := foldRune(r)
			if utf8.RuneLen(f) != n {
				return "", false
			}
			b = utf8.AppendRune(b, f)
		}
		i += n
	}
	return string(b), true
}

// Match reports for each pattern whether it matches text.
func (p *Patterns) Match(text string) []bool {
	out := make([]bool, len(p.pats))
	done := make([]bool, len(p.pats))
	tries := make([]int, len(p.pats))
	open := len(p.pats)
	folded := text
	if p.fold {
		ok := false
		if folded, ok = foldSameLen(text); !ok {
			for i, pt := range p.pats {
				out[i] = pt.re.MatchString(text)
			}
			return out
		}
	}
	p.set.Each(folded, func(at, lit int) bool {
		for _, i := range p.owners[lit] {
			pt := p.pats[i]
			if done[i] || pt.word && at > 0 && wordByte(text[at-1]) == wordByte(text[at]) {
				continue
			}
			if tries[i]++; tries[i] > 16+len(text)/sparse {
				out[i], done[i] = pt.re.MatchString(text), true
			} else if pt.matchAt(text, at) {
				out[i], done[i] = true, true
			}
			if done[i] {
				open--
			}
		}
		return open > 0
	})
	return out
}

// matchAt reports whether the pattern has a match that begins at the offset at.
func (p *pattern) matchAt(text string, at int) bool {
	if at == 0 {
		return p.first.MatchString(text)
	}
	_, n := utf8.DecodeLastRuneInString(text[:at])
	return p.later.MatchString(text[at-n:])
}

// wordByte reports a character that \b counts as one of a word.
func wordByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_'
}

// atWord reports whether every match of re begins with a word boundary assertion.
func atWord(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpWordBoundary:
		return true
	case syntax.OpCapture, syntax.OpConcat:
		return len(re.Sub) > 0 && atWord(re.Sub[0])
	case syntax.OpAlternate:
		return !slices.ContainsFunc(re.Sub, func(s *syntax.Regexp) bool { return !atWord(s) })
	}
	return false
}

// beginnings returns strings one of which every match of re begins with, none a beginning of another.
func beginnings(re *syntax.Regexp) []string {
	var all, out []string
	for _, p := range prefixes(re) {
		all = append(all, p.s)
	}
	slices.Sort(all)
	for _, s := range all {
		if len(out) == 0 || !strings.HasPrefix(s, out[len(out)-1]) {
			out = append(out, s)
		}
	}
	return out
}

// prefix is a string some matches begin with; end says that nothing is known of what follows it.
type prefix struct {
	s   string
	end bool
}

func prefixes(re *syntax.Regexp) []prefix {
	unknown := []prefix{{end: true}}
	switch re.Op {
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText,
		syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return []prefix{{}}
	case syntax.OpLiteral:
		if slices.Contains(re.Rune, utf8.RuneError) { // it also matches a byte that isn't UTF-8
			return unknown
		}
		return []prefix{{s: string(re.Rune)}}
	case syntax.OpCharClass:
		var out []prefix
		for i := 0; i < len(re.Rune); i += 2 {
			for r := re.Rune[i]; r <= re.Rune[i+1]; r++ {
				if len(out) == 8 || r == utf8.RuneError { // the class also matches bytes that aren't UTF-8
					return unknown
				}
				out = append(out, prefix{s: string(r)})
			}
		}
		return out
	case syntax.OpCapture:
		return prefixes(re.Sub[0])
	case syntax.OpQuest:
		return append([]prefix{{}}, prefixes(re.Sub[0])...)
	case syntax.OpStar, syntax.OpPlus, syntax.OpRepeat:
		// Once, then what follows; or once more, and then nothing is known.
		one := prefixes(re.Sub[0])
		out := slices.Clone(one)
		for _, p := range one {
			for _, q := range one {
				if !p.end {
					out = append(out, prefix{s: p.s + q.s, end: true})
				}
			}
		}
		if re.Op == syntax.OpStar || re.Op == syntax.OpRepeat && re.Min == 0 {
			out = append(out, prefix{})
		}
		return out
	case syntax.OpAlternate:
		var out []prefix
		for _, s := range re.Sub {
			out = append(out, prefixes(s)...)
		}
		return out
	case syntax.OpConcat:
		out := []prefix{{}}
		for _, s := range re.Sub {
			next := prefixes(s)
			longer := join(out, next)
			if len(longer) > maxPrefixes {
				longer = join(out, firstOnly(next))
			}
			if len(longer) > maxPrefixes {
				for i := range out {
					out[i].end = true
				}
				return out
			}
			out = longer
		}
		return out
	}
	return unknown
}

// join appends each of next to each of ps that doesn't end yet.
func join(ps, next []prefix) []prefix {
	var out []prefix
	for _, p := range ps {
		if p.end || len(p.s) >= maxPrefix {
			out = append(out, prefix{s: p.s, end: true})
			continue
		}
		for _, n := range next {
			out = append(out, prefix{s: p.s + n.s, end: n.end})
		}
	}
	return out
}

// firstOnly cuts ps to their first character.
func firstOnly(ps []prefix) []prefix {
	var out []prefix
	for _, p := range ps {
		if p.s != "" {
			_, n := utf8.DecodeRuneInString(p.s)
			p = prefix{s: p.s[:n], end: true}
		}
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}
