// Package markers builds the inline markers the content filter puts in place of removed content and escapes marker
// look-alikes in source text (10 Markers).
//
// Every ASCII marker an agent sees must have been put there by kelso. Before markers are inserted, Forgeries finds
// the positions in the original text whose "[" would start something an agent could read as a marker, and the
// filter replaces that "[" with screen.EscapeBracket. Marker texts never carry source-controlled characters that
// could end or extend a marker: every variable part goes through Token.
package markers

import (
	"crypto/rand"
	"encoding/base32"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"

	"viakelso.com/kelso/screen"
)

var (
	markerRE = regexp.MustCompile(screen.MarkerPattern)
	labelRE  = regexp.MustCompile(screen.LabelPattern)
)

// Forgeries returns the byte offsets of every "[" in s that starts a substring matching the marker grammar
// (screen.MarkerPattern or screen.LabelPattern), or that starts screen.MarkerPrefix even without a closing bracket.
// The second case matters because a marker inserted later in the same text could close an open "[kelso:" prefix
// from the source. Offsets are sorted and unique.
func Forgeries(s string) []int {
	if !strings.Contains(s, "[") {
		return nil
	}
	seen := map[int]bool{}
	for _, m := range markerRE.FindAllStringIndex(s, -1) {
		seen[m[0]] = true
	}
	for _, m := range labelRE.FindAllStringIndex(s, -1) {
		seen[m[0]] = true
	}
	for i := 0; ; {
		j := strings.Index(s[i:], screen.MarkerPrefix)
		if j < 0 {
			break
		}
		seen[i+j] = true
		i += j + 1
	}
	out := make([]int, 0, len(seen))
	for i := range seen {
		out = append(out, i)
	}
	slices.Sort(out)
	return out
}

// Escape replaces the "[" at every forgery position of s with screen.EscapeBracket and returns the result and the
// number of escapes.
func Escape(s string) (string, int) {
	pos := Forgeries(s)
	if len(pos) == 0 {
		return s, 0
	}
	var b strings.Builder
	b.Grow(len(s) + 2*len(pos))
	last := 0
	for _, p := range pos {
		b.WriteString(s[last:p])
		b.WriteString(screen.EscapeBracket)
		last = p + 1
	}
	b.WriteString(s[last:])
	return b.String(), len(pos)
}

// Token reduces a source- or config-controlled string to a marker-safe token: lower-case ASCII letters, digits, '.',
// '-' and '_' (other runes become '-'), at most 64 bytes, never empty.
func Token(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if b.Len() >= 64 {
			break
		}
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "x"
	}
	return out
}

// KindName renders a finding kind or item class for a marker: "auth_link" → "auth-link".
func KindName(kind string) string { return strings.ReplaceAll(Token(kind), "_", "-") }

// Removed is the marker of a dropped span or field: "[kelso:removed otp]", "[kelso:removed secret github-token]",
// "[kelso:removed rule:<name>]". label is the detector's label (may be empty); with kindOnly it is omitted.
func Removed(kind, label string, kindOnly bool) string {
	if !kindOnly && label != "" {
		return fmt.Sprintf("[kelso:removed %s %s]", KindName(kind), Token(label))
	}
	return fmt.Sprintf("[kelso:removed %s]", KindName(kind))
}

// RemovedRule is the marker of a value-rule match: "[kelso:removed rule:<name>]".
func RemovedRule(rule string) string { return "[kelso:removed rule:" + Token(rule) + "]" }

// Masked is the marker of a masked span: "[kelso:masked card ****1234]". hint is a partial value computed by the
// filter (never from untrusted text without Token-like sanitising); empty or kindOnly gives "[kelso:masked card]".
func Masked(kind, hint string, kindOnly bool) string {
	if kindOnly || hint == "" {
		return fmt.Sprintf("[kelso:masked %s]", KindName(kind))
	}
	return fmt.Sprintf("[kelso:masked %s %s]", KindName(kind), safeHint(hint))
}

// Withheld is the marker of a withheld span, field or item: "[kelso:withheld reset-link w_3m1a]".
func Withheld(reason, id string) string {
	return fmt.Sprintf("[kelso:withheld %s %s]", KindName(reason), Token(id))
}

// FilterUnavailable is the fail-closed marker: the filter couldn't run on the text (it was down, its rules didn't
// compile, the text was over its limit or not the JSON it expected).
const FilterUnavailable = "[kelso:withheld filter-unavailable]"

// Unreadable is the marker of a value a never_pass lock covers that the screen can't read (an encoded value that
// isn't text: an attachment, an image, bytes in another charset): the filter ran, and the lock keeps it back.
const Unreadable = "[kelso:withheld unreadable]"

// Unclassified is the marker of an item an auth_mail lock covers that couldn't be told apart from a sign-in mail
// (read without its sender or subject): the filter ran, and the lock keeps it back.
const Unclassified = "[kelso:withheld unclassified]"

// ReadNotAllowed is the marker of a field of a write's answer that shows an item the policy doesn't let the caller
// read. The write ran; the field is left out.
const ReadNotAllowed = "[kelso:withheld read-not-allowed]"

// Unavailable reports whether text is one of the markers of a value withheld because it couldn't be screened.
func Unavailable(text string) bool {
	return text == FilterUnavailable || text == Unreadable || text == Unclassified
}

// AuthMail is the whole-item marker: "[kelso:removed auth-mail: sign-in code from accounts.example.com]". what and
// domain are sanitised; an empty domain or kindOnly omits the explanation.
func AuthMail(what, domain string, kindOnly bool) string {
	if kindOnly || what == "" {
		return "[kelso:removed auth-mail]"
	}
	words := strings.Fields(what)
	for i, x := range words {
		words[i] = Token(x)
	}
	w := strings.Join(words, " ")
	if domain == "" {
		return "[kelso:removed auth-mail: " + w + "]"
	}
	return "[kelso:removed auth-mail: " + w + " from " + Token(domain) + "]"
}

// Release is the command an agent's user runs to release a withheld value.
func Release(id string) string { return "kelso content release " + Token(id) }

// safeHint keeps '*', '@' and Token characters.
func safeHint(s string) string {
	var b strings.Builder
	for _, r := range s {
		if b.Len() >= 64 {
			break
		}
		switch {
		case r == '*' || r == '@' || r == '.' || r == '-' || r == '+':
			b.WriteRune(r)
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			b.WriteRune(r)
		default:
			b.WriteByte('*')
		}
	}
	return b.String()
}

// idEncoding is lower-case base32 without padding.
var idEncoding = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// NewWithheldID returns a fresh withheld id "w_" + 16 base32 characters (80 bits) read from r, or from crypto/rand
// when r is nil.
func NewWithheldID(r io.Reader) (string, error) {
	if r == nil {
		r = rand.Reader
	}
	var b [10]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return "", fmt.Errorf("markers: withheld id: %w", err)
	}
	return "w_" + idEncoding.EncodeToString(b[:]), nil
}

// IsMarker reports whether s is exactly one ASCII marker or label.
func IsMarker(s string) bool {
	if m := markerRE.FindStringIndex(s); m != nil && m[0] == 0 && m[1] == len(s) {
		return true
	}
	m := labelRE.FindStringIndex(s)
	return m != nil && m[0] == 0 && m[1] == len(s)
}

// All returns every ASCII marker or label substring of s, in order.
func All(s string) []string {
	var out []string
	for _, m := range markerRE.FindAllStringIndex(s, -1) {
		out = append(out, s[m[0]:m[1]])
	}
	for _, m := range labelRE.FindAllStringIndex(s, -1) {
		out = append(out, s[m[0]:m[1]])
	}
	return out
}
