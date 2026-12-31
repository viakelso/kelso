package normalize

import (
	"slices"
	"strings"
	"testing"

	"golang.org/x/text/unicode/norm"

	"viakelso.com/kelso/screen/internal/matchgen"
)

// wholeNFKC is nfkcStage with one iterator over the whole text, ASCII included.
func wholeNFKC(src *mapped) *mapped {
	out := &mapped{}
	new(nfkc).piece(out, src, 0, len(src.b))
	return out
}

// NFKC of the pieces between runs of ASCII is NFKC of the whole, and so is the way back to the original.
func TestNFKCInPieces(t *testing.T) {
	r := matchgen.New(8)
	for range 8000 {
		s := matchgen.Mix(r, []string{"a", "e\u0301", "\u0301", "\u0327\u0301", "ﬁ", "４", "한", "\u1100\u1161\u11a8", "①", "½", "\u00a0", "é", "K",
			"ой", "\u0344", "\u034f", "\xe2\x80", "\xff", "Å", "क\u093c", "\u0958", "ﷺ", "plain text", "\n", "=\u0338"})
		m := identity(s)
		got, want := nfkcStage(m), wholeNFKC(m)
		if string(got.b) != string(want.b) || !slices.Equal(got.lo, want.lo) || !slices.Equal(got.hi, want.hi) {
			t.Fatalf("%q: %q %v %v, want %q %v %v", s, got.b, got.lo, got.hi, want.b, want.lo, want.hi)
		}
		if string(got.b) != norm.NFKC.String(s) {
			t.Fatalf("%q: %q isn't its NFKC", s, got.b)
		}
	}
}

// The words of a text that isn't English share one iterator: the work and the garbage don't grow with a new one for each.
func TestNFKCOfManyPiecesAllocatesOnce(t *testing.T) {
	for _, word := range []string{"привет ", "e\u0301 ", "größer "} {
		m := identity(strings.Repeat(word, 5000))
		if n := testing.AllocsPerRun(5, func() { nfkcStage(m) }); n > 100 {
			t.Errorf("%q 5000 times: %.0f allocations", word, n)
		}
	}
}

// A text that no stage changes is given back as the stages would give it.
func TestPlainTextIsWhatTheStagesGive(t *testing.T) {
	r := matchgen.New(9)
	fast := 0
	for range 1000 {
		s := matchgen.Mix(r, []string{"plain", "a\tb\r\n", "482913", "~", "\x7f", "\x00", "\x1b[1m", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"})
		got := Normalize(s, Options{ContentType: "text/plain"})
		want := finish(identity(s), Flags{}, len(s))
		if got.S != want.S || got.Flags != want.Flags {
			t.Fatalf("%q: %q %+v, want %q %+v", s, got.S, got.Flags, want.S, want.Flags)
		}
		for a := -1; a <= len(got.S)+1; a++ {
			for b := a - 1; b <= len(got.S)+1; b++ {
				gs, ge := got.Span(a, b)
				if ws, we := want.Span(a, b); gs != ws || ge != we {
					t.Fatalf("%q [%d,%d): [%d,%d), want [%d,%d)", s, a, b, gs, ge, ws, we)
				}
			}
		}
		if got.same {
			fast++
		}
	}
	if fast < 100 {
		t.Errorf("only %d texts took the short way", fast)
	}
}
