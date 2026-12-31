package inject

import (
	"regexp"
	"strings"
	"testing"

	"viakelso.com/kelso/screen/internal/matchgen"
)

// Every pattern answers as when it is run over the whole text.
func TestHitsAreThoseOfThePatterns(t *testing.T) {
	roleTag := -1
	var res []*regexp.Regexp
	for i, p := range patterns {
		if p.name == "role-tag" {
			roleTag = i
		}
		res = append(res, p.re)
	}
	res = append(res, delimiterRE, toolCallRE)
	r := matchgen.New(3)
	matched, lines := make([]int, len(res)), 0
	all := append([]*regexp.Regexp{roleLineRE}, res...)
	for n := range 200 * len(all) {
		pieces := []string{"system", "\n## System: x", "#", "ignore", "you\n\n\nare", "."}
		for range 6 {
			pieces = append(pieces, matchgen.Match(r, all[n%len(all)]))
		}
		s := detection(matchgen.Mix(r, pieces))
		got := hits(s)
		for i, re := range res {
			want := re.MatchString(s)
			if i == roleTag && roleLineRE.MatchString(s) {
				want = true
				lines++
			}
			if got[i] != want {
				t.Fatalf("%s on %q: %v, want %v", re, s, got[i], want)
			}
			if want {
				matched[i]++
			}
		}
	}
	for i, n := range matched {
		if n < 20 {
			t.Errorf("%s matched only %d texts, so little was compared", res[i], n)
		}
	}
	if lines < 20 {
		t.Errorf("a role began a line in only %d texts", lines)
	}
}

// What may stand between the beginning of a line and the role: white space and up to four '#'.
func TestRoleLine(t *testing.T) {
	for s, want := range map[string]bool{
		"system: x": true, "a\nsystem: x": true, " \n # \n system prompt : x": true, "a\n####system: x": true,
		"a\n#####system: x": false, "a system: x": false, "a\n# # system: x": false, "a\n-system: x": false,
		"a # system: x": false, "system:": false, "a system b\n\n assistant:\n\nx": true,
	} {
		if got := roleLine(s); got != want || got != roleLineRE.MatchString(s) {
			t.Errorf("%q: %v", s, got)
		}
	}
	if roleLine(strings.Repeat("system ", 1000)) {
		t.Error("a word that begins no role line")
	}
}
