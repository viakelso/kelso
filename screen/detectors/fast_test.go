package detectors

import (
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/screen/internal/literal"
	"viakelso.com/kelso/screen/internal/matchgen"
)

// urls finds what the pattern of a URL finds, in any case and at a word boundary only.
func TestURLsAreThoseOfThePattern(t *testing.T) {
	re := regexp.MustCompile(`(?i)\bhttps?://[^\s<>"'\x60]+`)
	r := matchgen.New(4)
	found := 0
	for range 5000 {
		s := matchgen.Mix(r, []string{"http://", "https://", "HTTPS://a", "httpſ://b", "xhttp://c", "_http://c", "éhttp://d", "://",
			"ftp://x", "https", "a.example/x?u=https://b.example.", "'", "`", "\f", "\v", ")", matchgen.Match(r, re)})
		var want [][2]int
		for _, m := range re.FindAllStringIndex(s, -1) {
			want = append(want, [2]int{m[0], m[0] + len(strings.TrimRight(s[m[0]:m[1]], ".,;:!?)]}>*'\""))})
		}
		if got := urls(s); !reflect.DeepEqual(got, want) {
			t.Fatalf("%q: %v, want %v", s, got, want)
		}
		found += len(want)
	}
	if found < 2500 {
		t.Errorf("only %d URLs were compared", found)
	}
}

// A rule with a literal too short for the set is still looked for, and doesn't take the places of its neighbours.
func TestRuleSetFindsThePlacesOfEveryRule(t *testing.T) {
	rules := []secretRule{{pre: []string{"ab", "."}}, {pre: []string{"cd", "aa"}}, {}, {pre: []string{"."}}, {pre: []string{"ef"}}}
	rs := newRuleSet(rules, func(r secretRule) []string { return r.pre })
	for _, text := range []string{"", "ef", "ab.cd aaaa.ef", "cdcd.ab"} {
		found := rs.set.All(text)
		for i, r := range rules {
			if got, want := rs.positions(text, found, i, r.pre), anchorPositions(text, r.pre); !slices.Equal(got, want) {
				t.Errorf("%q, rule %d: %v, want %v", text, i, got, want)
			}
		}
	}
}

// Every text a label pattern matches holds one of labelWords, so signInLabel misses none.
func TestLabelWordsAreInEveryLabel(t *testing.T) {
	r := matchgen.New(5)
	for _, re := range []*regexp.Regexp{signInLabels, signInRightBefore, signInToName} {
		matched := 0
		for range 3000 {
			s := matchgen.Match(r, re)
			if !re.MatchString(s) {
				continue
			}
			matched++
			if !labelWords.Contains(literal.Fold(s)) {
				t.Fatalf("%q matches and holds no label word", s)
			}
		}
		if matched < 300 {
			t.Errorf("%.40s…: only %d matches were made", re, matched)
		}
	}
}

// The literals of the secret rules are found as by a search for each rule's own, which doesn't count overlapping ones.
func TestRuleSetPositions(t *testing.T) {
	var pieces []string
	for _, x := range secretRules {
		pieces = append(append(pieces, x.pre...), x.anchors...)
	}
	r := matchgen.New(6)
	for range 800 {
		s := matchgen.Mix(r, append(pieces, "xoxoxox", "AKIAKIA", "ASIASIA", "_v1_v1_"))
		pre, anchors := secretPre.set.All(s), secretAnchors.set.All(s)
		for i, x := range secretRules {
			if got, want := secretPre.positions(s, pre, i, x.pre), anchorPositions(s, x.pre); !reflect.DeepEqual(got, want) {
				t.Fatalf("%s in %q: %v, want %v", x.label, s, got, want)
			}
			if got, want := secretAnchors.positions(s, anchors, i, x.anchors), anchorPositions(s, x.anchors); !reflect.DeepEqual(got, want) {
				t.Fatalf("%s in %q: %v, want %v", x.label, s, got, want)
			}
		}
	}
}
