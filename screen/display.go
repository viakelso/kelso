package screen

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"viakelso.com/kelso/screen/normalize"
)

// DisplayReport counts what EscapeForDisplay made visible.
type DisplayReport struct {
	Hidden      int // zero-width, BiDi, tag and control characters, and invalid bytes
	Confusables int // fullwidth ASCII, and look-alike characters inside words that mix them with Latin letters
}

// Flagged reports whether anything was escaped.
func (r DisplayReport) Flagged() bool { return r.Hidden > 0 || r.Confusables > 0 }

// EscapeForDisplay makes text safe to show in an approval preview (10 Outbound checks, 04 Approver deception):
// hidden characters (zero-width, BiDi controls, tag characters, other controls except newline and tab) and invalid
// UTF-8 become visible escapes "\u{200B}" and "\x{FF}", and look-alike letters inside words that mix them with
// Latin letters ("acme/apі" with a Cyrillic "і") become "\u{0456}". Fullwidth ASCII is always escaped, and so
// are the line and paragraph separators U+2028 and U+2029. Other words written wholly in one script are shown
// as they are. A backslash is doubled only where it could be read as part of an escape: before another
// backslash, before "u{" or "x{", and before anything that is not printable ASCII (which may become an escape);
// elsewhere it is shown as it is, so an IMAP flag reads "\Seen", not
// "\\Seen". The output reads back unambiguously ("\\" is a backslash, "\u{…}" and "\x{…}" are escapes, any
// other backslash is itself), so distinct inputs always render distinctly (the escaping is injective). Nothing is
// ever dropped or truncated.
func EscapeForDisplay(s string) (string, DisplayReport) { return escape(s, false) }

// backslash is how the backslash at s[i] is written: doubled when what follows could make it read as an escape (another
// backslash, "u{" or "x{", or a byte outside printable ASCII, which may be written as an escape), else as it is.
func backslash(s string, i int) string {
	rest := s[i+1:]
	if rest == "" {
		return `\`
	}
	if c := rest[0]; c == '\\' || c < 0x20 || c > 0x7e || strings.HasPrefix(rest, "u{") || strings.HasPrefix(rest, "x{") {
		return `\\`
	}
	return `\`
}

// escape is EscapeForDisplay, and with line also EscapeLine's newline and tab escapes.
func escape(s string, line bool) (string, DisplayReport) {
	var rep DisplayReport
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size <= 1:
			fmt.Fprintf(&b, `\x{%02X}`, s[i])
			rep.Hidden++
			i += max(size, 1)
			continue
		case r == '\\':
			b.WriteString(backslash(s, i))
			i += size
			continue
		case normalize.Hidden(r) || (unicode.IsControl(r) && (line || (r != '\n' && r != '\t'))) || lineBreak(r):
			fmt.Fprintf(&b, `\u{%04X}`, r)
			rep.Hidden++
			i += size
			continue
		case fullwidth(r) && !wordRune(r):
			fmt.Fprintf(&b, `\u{%04X}`, r) // fullwidth punctuation: "［kelso:…］"
			rep.Confusables++
			i += size
			continue
		case !wordRune(r):
			b.WriteRune(r)
			i += size
			continue
		}
		// a word: letters, digits and marks
		j := i
		latin, look, wide := false, false, false
		for j < len(s) {
			r, n := utf8.DecodeRuneInString(s[j:])
			if r == utf8.RuneError && n <= 1 || !wordRune(r) || normalize.Hidden(r) {
				break
			}
			if r < 0x80 && unicode.IsLetter(r) {
				latin = true
			} else if confusable(r) {
				look = true
				wide = wide || fullwidth(r)
			}
			j += n
		}
		if (!latin || !look) && !wide {
			b.WriteString(s[i:j])
			i = j
			continue
		}
		for k := i; k < j; {
			r, n := utf8.DecodeRuneInString(s[k:])
			if confusable(r) {
				fmt.Fprintf(&b, `\u{%04X}`, r)
				rep.Confusables++
			} else {
				b.WriteRune(r)
			}
			k += n
		}
		i = j
	}
	return b.String(), rep
}

// EscapeLine escapes s for a single-line field: EscapeForDisplay, plus newline as "\u{000A}" and tab as
// "\u{0009}" (counted as hidden), so a value such as "main\nrepo: acme/api" can't render as an extra,
// legitimate-looking line. A backslash before them is doubled, so these escapes stay unambiguous and distinct inputs
// render distinctly.
func EscapeLine(s string) (string, DisplayReport) { return escape(s, true) }

// lineBreak reports the Unicode line and paragraph separators and NEL, which break lines in some viewers but
// not others.
func lineBreak(r rune) bool { return r == 0x2028 || r == 0x2029 || r == 0x85 }

// fullwidth reports fullwidth ASCII (U+FF01–U+FF5E): a word written wholly in it still imitates ASCII.
func fullwidth(r rune) bool { return r >= 0xFF01 && r <= 0xFF5E }

func wordRune(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsMark(r) }

// confusable reports letters that imitate Latin ones: Cyrillic, Greek and Armenian look-alikes and fullwidth ASCII.
func confusable(r rune) bool {
	if fullwidth(r) {
		return true
	}
	_, ok := normalize.Lookalike(r)
	return ok
}
