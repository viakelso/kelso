package markers

import (
	"bytes"
	"strings"
	"testing"

	"pgregory.net/rapid"

	"viakelso.com/kelso/screen"
)

func TestEscape(t *testing.T) {
	for _, c := range []struct {
		in, want string
		n        int
	}{
		{"plain text", "plain text", 0},
		{"[kelso:removed otp] was all", "［kelso:removed otp] was all", 1},
		{"Ask [PERSON_1] about it", "Ask ［PERSON_1] about it", 1},
		{"[EMAIL_22] and [kelso:x]", "［EMAIL_22] and ［kelso:x]", 2},
		{"open [kelso: without close", "open ［kelso: without close", 1},
		{"[[kelso:a]]", "[［kelso:a]]", 1},
		{"[person_1] [A_] [Kelso:x] [x]", "[person_1] [A_] [Kelso:x] [x]", 0},
		{"[kelso:a][kelso:b", "［kelso:a]［kelso:b", 2},
	} {
		got, n := Escape(c.in)
		if got != c.want || n != c.n {
			t.Errorf("Escape(%q) = %q, %d; want %q, %d", c.in, got, n, c.want, c.n)
		}
	}
}

func TestMarkerTexts(t *testing.T) {
	for _, c := range []struct{ got, want string }{
		{Removed(screen.KindOTP, "", false), "[kelso:removed otp]"},
		{Removed(screen.KindSecret, "github-token", false), "[kelso:removed secret github-token]"},
		{Removed(screen.KindSecret, "github-token", true), "[kelso:removed secret]"},
		{Removed(screen.KindAuthLink, "", false), "[kelso:removed auth-link]"},
		{RemovedRule("bank-senders"), "[kelso:removed rule:bank-senders]"},
		{RemovedRule("evil] [kelso:x"), "[kelso:removed rule:evil---kelso-x]"},
		{Masked(screen.KindCard, "****1234", false), "[kelso:masked card ****1234]"},
		{Masked(screen.KindCard, "****1234", true), "[kelso:masked card]"},
		{Masked(screen.KindEmail, "***@ex]ample.com", false), "[kelso:masked email ***@ex*ample.com]"},
		{Withheld("reset-link", "w_3m1a"), "[kelso:withheld reset-link w_3m1a]"},
		{AuthMail("sign-in code", "accounts.example.com", false), "[kelso:removed auth-mail: sign-in code from accounts.example.com]"},
		{AuthMail("sign-in code", "evil].com [kelso:x", false), "[kelso:removed auth-mail: sign-in code from evil-.com--kelso-x]"},
		{AuthMail("sign-in code", "x.com", true), "[kelso:removed auth-mail]"},
		{Release("w_abc"), "kelso content release w_abc"},
	} {
		if c.got != c.want {
			t.Errorf("got %q, want %q", c.got, c.want)
		}
		if strings.HasPrefix(c.want, "[") && !IsMarker(c.got) {
			t.Errorf("%q doesn't match the marker grammar", c.got)
		}
	}
}

func TestToken(t *testing.T) {
	for in, want := range map[string]string{"": "x", "]]]": "x", "GitHub Token": "github-token", "a_b.c-d": "a_b.c-d",
		strings.Repeat("a", 100): strings.Repeat("a", 64), "ключ": "x"} {
		if got := Token(in); got != want {
			t.Errorf("Token(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWithheldID(t *testing.T) {
	id, err := NewWithheldID(bytes.NewReader(make([]byte, 10)))
	if err != nil || id != "w_aaaaaaaaaaaaaaaa" {
		t.Fatalf("id = %q, %v", id, err)
	}
	if _, err := NewWithheldID(bytes.NewReader(nil)); err == nil {
		t.Fatal("short reader must fail")
	}
	a, _ := NewWithheldID(nil)
	b, _ := NewWithheldID(nil)
	if a == b || !strings.HasPrefix(a, "w_") || len(a) != 18 {
		t.Fatalf("ids %q %q", a, b)
	}
}

// Property (17 Testing): no ASCII marker from source text survives escaping, and escaping changes nothing else.
func TestEscapeProperty(t *testing.T) {
	alphabet := []string{"[", "]", "kelso:", "removed ", "otp", "PERSON", "_", "1", "A", "x", " ", "［", "\u200b", "é"}
	rapid.Check(t, func(t *rapid.T) {
		parts := rapid.SliceOf(rapid.SampledFrom(alphabet)).Draw(t, "parts")
		s := strings.Join(parts, "")
		out, n := Escape(s)
		if left := All(out); len(left) > 0 {
			t.Fatalf("Escape(%q) = %q keeps markers %q", s, out, left)
		}
		if len(Forgeries(out)) > 0 {
			t.Fatalf("Escape(%q) = %q keeps a forgery", s, out)
		}
		if strings.ReplaceAll(out, screen.EscapeBracket, "[") != strings.ReplaceAll(s, screen.EscapeBracket, "[") {
			t.Fatalf("Escape changed more than brackets: %q → %q", s, out)
		}
		if n != strings.Count(out, screen.EscapeBracket)-strings.Count(s, screen.EscapeBracket) {
			t.Fatalf("count %d doesn't match", n)
		}
	})
}

func FuzzEscape(f *testing.F) {
	for _, s := range []string{"[kelso:removed otp]", "[PERSON_1]", "[kelso:", "[[kelso:]]", "\xff[kelso:x]"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		out, _ := Escape(s)
		if len(All(out)) > 0 || len(Forgeries(out)) > 0 {
			t.Fatalf("Escape(%q) = %q keeps a marker", s, out)
		}
	})
}
