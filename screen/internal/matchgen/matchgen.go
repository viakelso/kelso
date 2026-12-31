// Package matchgen writes texts that a pattern matches, for tests that compare two ways to look for it: random text alone
// hardly ever holds a match.
package matchgen

import (
	"regexp"
	"regexp/syntax"
	"strings"
	"unicode"
)

// Rand is a sequence of numbers that is the same on every run (splitmix64), so that a failure comes back.
type Rand struct{ state uint64 }

// New returns the sequence of seed.
func New(seed uint64) *Rand { return &Rand{state: seed} }

// IntN returns the next number, in [0, n).
func (r *Rand) IntN(n int) int {
	r.state += 0x9e3779b97f4a7c15
	z := r.state
	z = (z ^ z>>30) * 0xbf58476d1ce4e5b9
	z = (z ^ z>>27) * 0x94d049bb133111eb
	return int((z ^ z>>31) >> 1 % uint64(n)) //nolint:gosec // both fit
}

// Match returns a text built after re. It matches re unless an assertion (\b, ^, $) fails in it.
func Match(r *Rand, re *regexp.Regexp) string {
	tree, err := syntax.Parse(re.String(), syntax.Perl)
	if err != nil {
		panic(err) //nolint:forbidigo // for tests only
	}
	var b strings.Builder
	write(r, &b, tree)
	return b.String()
}

func write(r *Rand, b *strings.Builder, re *syntax.Regexp) {
	times := func(lo, hi int) {
		if hi < 0 || hi > lo+4 && r.IntN(4) > 0 {
			hi = lo + 4
		}
		for range lo + r.IntN(hi-lo+1) {
			write(r, b, re.Sub[0])
		}
	}
	switch re.Op {
	case syntax.OpLiteral:
		for _, c := range re.Rune {
			if re.Flags&syntax.FoldCase != 0 {
				for range r.IntN(3) {
					c = unicode.SimpleFold(c)
				}
			}
			b.WriteRune(c)
		}
	case syntax.OpCharClass:
		if r.IntN(2) == 0 && holds(re.Rune, ' ') {
			b.WriteByte(' ') // more often than by chance, so that words stay apart
			return
		}
		// Mostly ASCII, where the class has any.
		k := 2 * r.IntN(len(re.Rune)/2)
		if re.Rune[0] < 0x80 && r.IntN(8) > 0 {
			for re.Rune[k] >= 0x80 {
				k -= 2
			}
		}
		lo, hi := re.Rune[k], re.Rune[k+1]
		if lo < 0x80 && hi >= 0x80 {
			hi = max(lo, 0x7e)
		}
		b.WriteRune(lo + rune(r.IntN(int(hi-lo)+1))) //nolint:gosec // within the class
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		b.WriteByte(byte(' ' + r.IntN(95))) //nolint:gosec // printable ASCII
	case syntax.OpBeginLine:
		b.WriteByte('\n')
	case syntax.OpCapture, syntax.OpConcat:
		for _, s := range re.Sub {
			write(r, b, s)
		}
	case syntax.OpAlternate:
		write(r, b, re.Sub[r.IntN(len(re.Sub))])
	case syntax.OpStar:
		times(0, -1)
	case syntax.OpPlus:
		times(1, -1)
	case syntax.OpQuest:
		times(0, 1)
	case syntax.OpRepeat:
		times(re.Min, re.Max)
	}
}

// holds reports whether a class, the bounds of its ranges, has c.
func holds(class []rune, c rune) bool {
	for i := 0; i < len(class); i += 2 {
		if class[i] <= c && c <= class[i+1] {
			return true
		}
	}
	return false
}

// Mix joins random pieces of texts with spaces, line ends, nothing or other characters between them, some cut short.
func Mix(r *Rand, texts []string) string {
	seps := []string{" ", " ", " ", "\n", "", "", ". ", "\t", "\r\n", "  \n\n", "a", "_", "7", "é", "\u200b", "\xff", "[", "<", "#", "://"}
	var b strings.Builder
	for range 1 + r.IntN(8) {
		t := texts[r.IntN(len(texts))]
		if r.IntN(4) == 0 && len(t) > 0 {
			t = t[r.IntN(len(t)):]
		}
		if r.IntN(4) == 0 {
			t = t[:r.IntN(len(t)+1)]
		}
		b.WriteString(t)
		b.WriteString(seps[r.IntN(len(seps))])
	}
	return b.String()
}
