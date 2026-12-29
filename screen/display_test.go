package screen_test

import (
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"pgregory.net/rapid"

	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/normalize"
)

func TestEscapeForDisplay(t *testing.T) {
	for _, c := range []struct {
		in, want      string
		hidden, confs int
	}{
		{"acme/api", "acme/api", 0, 0},
		{"acme/apі", `acme/ap\u{0456}`, 0, 1},                    // Cyrillic і in a Latin word
		{"раypal.com", `\u{0440}\u{0430}ypal.com`, 0, 2},         // Cyrillic р and а
		{"Привет, мир", "Привет, мир", 0, 0},                     // a whole Russian phrase stays
		{"ｇithub", `\u{FF47}ithub`, 0, 1},                        // fullwidth g
		{"pay\u200bpal", `pay\u{200B}pal`, 1, 0},                 // zero-width space
		{"invoice\u202egpj.exe", `invoice\u{202E}gpj.exe`, 1, 0}, // RLO
		{"x\U000E0041y", `x\u{E0041}y`, 1, 0},                    // tag character
		{"a\x1bb\rc\nd\te", `a\u{001B}b\u{000D}c` + "\nd\te", 2, 0},
		{"bad \xff byte", `bad \x{FF} byte`, 1, 0},
		{`literal \u{200B}`, `literal \\u{200B}`, 0, 0},
		{`path C:\users`, `path C:\users`, 0, 0},   // a backslash that starts no escape is shown once
		{`\Flagged \Seen`, `\Flagged \Seen`, 0, 0}, // IMAP flags
		{`end\`, `end\`, 0, 0},
		{"a\\\n", "a\\\\\n", 0, 0},       // before a line break, which EscapeLine escapes
		{"\\\u200b", `\\\u{200B}`, 1, 0}, // a backslash before a hidden character
		{`\\u{200B}`, `\\\\u{200B}`, 0, 0},
		{"\uFF47\uFF49\uFF54\uFF48\uFF55\uFF42", `\u{FF47}\u{FF49}\u{FF54}\u{FF48}\u{FF55}\u{FF42}`, 0, 6}, // all-fullwidth word
		{"\uFF3Bkelso:removed otp\uFF3D", `\u{FF3B}kelso:removed otp\u{FF3D}`, 0, 2},                       // fullwidth brackets
		{"line\u2028break\u2029para", `line\u{2028}break\u{2029}para`, 2, 0},
	} {
		got, rep := screen.EscapeForDisplay(c.in)
		if got != c.want || rep.Hidden != c.hidden || rep.Confusables != c.confs {
			t.Errorf("EscapeForDisplay(%q) = %q %+v; want %q hidden %d confusables %d", c.in, got, rep, c.want, c.hidden, c.confs)
		}
		if rep.Flagged() != (c.hidden+c.confs > 0) {
			t.Errorf("Flagged(%q)", c.in)
		}
	}
}

func FuzzEscapeForDisplay(f *testing.F) {
	for _, s := range []string{"acme/apі", "\u200b\u202e\U000E0041", "\xff\xfe", `\u{41}`, "ﬁ", "Ꭺ"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		out, _ := screen.EscapeForDisplay(s)
		if !utf8.ValidString(out) {
			t.Fatalf("invalid UTF-8 out of %q", s)
		}
		for _, r := range out {
			if normalize.Hidden(r) || (r < 0x20 && r != '\n' && r != '\t') {
				t.Fatalf("hidden rune %U survived in %q", r, out)
			}
		}
		if len(s) > 0 && len(out) == 0 {
			t.Fatal("dropped text")
		}
		if back, ok := unescapeDisplay(out); !ok || back != s {
			t.Fatalf("EscapeForDisplay(%q) = %q reads back as %q (ok %v)", s, out, back, ok)
		}
	})
}

// unescapeDisplay reads EscapeForDisplay's output back: "\\" is a backslash, "\u{X}" a rune and "\x{XX}" a byte;
// any other backslash is itself, when what follows is printable ASCII other than a backslash, "u{" and "x{", or
// nothing. A backslash before anything else is malformed. That every output reads back to its input proves the
// escaping injective.
func unescapeDisplay(s string) (string, bool) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			b.WriteByte(s[i])
			continue
		}
		if i+1 < len(s) && s[i+1] == '\\' {
			b.WriteByte('\\')
			i++
			continue
		}
		if i+2 >= len(s) || (s[i+1] != 'u' && s[i+1] != 'x') || s[i+2] != '{' {
			if i+1 < len(s) && (s[i+1] < 0x20 || s[i+1] > 0x7e) {
				return "", false
			}
			b.WriteByte('\\') // a backslash that starts no escape is itself
			continue
		}
		end := strings.IndexByte(s[i+3:], '}')
		if end < 0 {
			return "", false
		}
		n, err := strconv.ParseUint(s[i+3:i+3+end], 16, 32)
		if err != nil {
			return "", false
		}
		if s[i+1] == 'x' {
			b.WriteByte(byte(n))
		} else {
			b.WriteRune(rune(n))
		}
		i += 3 + end
	}
	return b.String(), true
}

// displayText draws strings rich in backslashes, escape look-alikes, hidden characters, invalid bytes and
// confusables, where collisions would show.
func displayText(t *rapid.T, label string) string {
	parts := []string{`\`, "u", "x", "{", "}", "200B", "FF", "\u200b", "\u202e", "\xff", "\n", "\t", "a", "і", "ｇ",
		"\u2028", "\U000E0041", " ", `\u{200B}`, `\x{FF}`}
	return strings.Join(rapid.SliceOfN(rapid.SampledFrom(parts), 0, 12).Draw(t, label), "")
}

// Property: distinct inputs render distinctly, and every rendering reads back to its input.
func TestEscapeForDisplayIsInjective(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		a := rapid.OneOf(rapid.String(), rapid.Custom(func(t *rapid.T) string { return displayText(t, "a") })).Draw(t, "a")
		b := rapid.OneOf(rapid.String(), rapid.Custom(func(t *rapid.T) string { return displayText(t, "b") })).Draw(t, "b")
		ea, _ := screen.EscapeForDisplay(a)
		eb, _ := screen.EscapeForDisplay(b)
		if a != b && ea == eb {
			t.Fatalf("%q and %q both render as %q", a, b, ea)
		}
		if back, ok := unescapeDisplay(ea); !ok || back != a {
			t.Fatalf("EscapeForDisplay(%q) = %q reads back as %q (ok %v)", a, ea, back, ok)
		}
		// EscapeLine too: its newline and tab escapes follow a backslash the same way.
		la, _ := screen.EscapeLine(a)
		if back, ok := unescapeDisplay(la); !ok || back != a || strings.ContainsAny(la, "\n\t") {
			t.Fatalf("EscapeLine(%q) = %q reads back as %q (ok %v)", a, la, back, ok)
		}
	})
	// A backslash before a hidden character and the literal escape must not render alike.
	x, _ := screen.EscapeForDisplay("\\\u200b")
	y, _ := screen.EscapeForDisplay(`\u{200B}`)
	if x == y {
		t.Fatalf("both render as %q", x)
	}
}
