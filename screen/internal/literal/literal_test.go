package literal

import (
	"reflect"
	"regexp"
	"strings"
	"testing"

	"viakelso.com/kelso/screen/internal/matchgen"
)

// A set finds what a search for each string on its own finds, overlapping occurrences and strings inside others too.
func TestSetFindsEveryOccurrence(t *testing.T) {
	lits := []string{"aba", "ab", "bab", "код", "コード", "xox", "a b", "\xffa"}
	r := matchgen.New(1)
	for range 2000 {
		text := matchgen.Mix(r, append([]string{"a", "b", "ababab", "xoxox", "ко", "\xff"}, lits...))
		var want [][]int
		for i, l := range lits {
			for at := 0; at < len(text); at++ {
				if strings.HasPrefix(text[at:], l) {
					if want == nil {
						want = make([][]int, len(lits))
					}
					want[i] = append(want[i], at)
				}
			}
		}
		s := NewSet(lits)
		if got := s.All(text); !reflect.DeepEqual(got, want) {
			t.Fatalf("%q: %v, want %v", text, got, want)
		}
		if s.Contains(text) != (want != nil) {
			t.Fatalf("%q: Contains", text)
		}
	}
}

// Patterns gives the answers of the patterns themselves, whatever a pattern begins with and in whatever case.
func TestPatternsMatchAsTheirRegexps(t *testing.T) {
	for _, exprs := range [][]string{
		{`\b(?:new|old)\s+(?:big\s+)?things?\b`, `\bfrom\s*now\b|\bact\s+as\b`, `<\s*/?\s*(?:tool|user)\s*>|<\|\s*end`,
			`\{\s*"name"\s*:`, `(?:⟦|\[\[)\s*x`, `do(?:-|n'?)t[^.\n]{0,20}?\btell\b`, `не\s+надо`, `(?m)^ab{2,3}c$`},
		{`(?i)\b(?:click|use|tasks?)\s+(?:the\s+)?(?:link|button)\b`, `(?i)подтвер\S*\s+вход`, `(?i)straße|ßx`},
	} {
		var res []*regexp.Regexp
		for _, e := range exprs {
			res = append(res, regexp.MustCompile(e))
		}
		p := NewPatterns(res...)
		r := matchgen.New(2)
		matched := make([]int, len(res))
		for range 2000 {
			pieces := []string{"new", "the", "act", "K", "ſ", "ẞ", "\n", "end"}
			for _, re := range res {
				pieces = append(pieces, matchgen.Match(r, re))
			}
			text := matchgen.Mix(r, pieces)
			for i, got := range p.Match(text) {
				want := res[i].MatchString(text)
				if got != want {
					t.Fatalf("%s on %q: %v, want %v", exprs[i], text, got, want)
				}
				if want {
					matched[i]++
				}
			}
		}
		for i, n := range matched {
			if n < 30 {
				t.Errorf("%s matched only %d texts, so little was compared", exprs[i], n)
			}
		}
	}
}

// Past the number of places a text is worth trying at, the answer comes from one run over it and stays the same.
func TestPatternsOnDenseText(t *testing.T) {
	p := NewPatterns(regexp.MustCompile(`\bsend\b[^.]{0,9}?\bkey\b`))
	dense := strings.Repeat("send ", 1000)
	if p.Match(dense)[0] || !p.Match(dense + "a key")[0] {
		t.Fatal("wrong answer on a dense text")
	}
}

// A pattern that can begin with anything can't be looked for by its beginning; it must not be taken for one never found.
func TestPatternsRefuseAnOpenBeginning(t *testing.T) {
	for _, e := range []string{`\s*x`, `[^a]bc`, `a?`, `.foo`, `a|bcd`, `\x{FFFD}`, `ab|\x{FFFD}cd`} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s was accepted", e)
				}
			}()
			NewPatterns(regexp.MustCompile(e))
		}()
	}
}
