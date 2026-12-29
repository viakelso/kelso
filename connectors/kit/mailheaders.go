package kit

import (
	"regexp"
	"strings"
)

// Header readings both mail connectors (google, mail) project the same way, so a message reads alike whichever
// connection it came through.

// mailAtLike are characters that read as "@" (fullwidth, small form), replaced before looking for addresses in names.
var mailAtLike = strings.NewReplacer("＠", "@", "﹫", "@")

// mailDotLike are characters that read as "." in a host name (fullwidth, ideographic and halfwidth full stops, small
// full stop, one dot leader), replaced before looking for addresses in names: `ceo@corp．example` shows a host.
var mailDotLike = strings.NewReplacer("．", ".", "。", ".", "｡", ".", "﹒", ".", "\u2024", ".")

// mailNameAddress finds address-shaped text in a display name.
var mailNameAddress = regexp.MustCompile(`[^\s<>()\[\]"',;:@]+@[^\s<>()\[\]"',;:@]+\.[^\s<>()\[\]"',;:@]+`)

// mailBidiControl reports the Unicode bidirectional controls (embeddings, overrides, isolates and marks), which can
// make "elpmaxe.proc@oec" read as ceo@corp.example.
func mailBidiControl(r rune) bool {
	return r == '\u061c' || r == '\u200e' || r == '\u200f' || (r >= '\u202a' && r <= '\u202e') || (r >= '\u2066' && r <= '\u2069')
}

// MailNameShowsOtherAddress reports whether a display name contains something shaped like a mail address that
// differs from addr (case-insensitive), an "@" look-alike character at all, or an "@" with a bidirectional control
// (which reorders what a reader sees): the display-name spoofing signal (`"ceo@corp.example" <x@evil.example>`).
// "." look-alikes read as ".". Check the name before cutting it, so an address past the cut still counts.
func MailNameShowsOtherAddress(name, addr string) bool {
	if name == "" {
		return false
	}
	norm := mailAtLike.Replace(name)
	if norm != name && strings.Contains(norm, "@") {
		return true
	}
	if strings.Contains(norm, "@") && strings.ContainsFunc(norm, mailBidiControl) {
		return true
	}
	norm = mailDotLike.Replace(norm)
	// Every address-shaped match counts, however many copies of the sender's own address come first.
	for rest := norm; ; {
		loc := mailNameAddress.FindStringIndex(rest)
		if loc == nil {
			return false
		}
		if !strings.EqualFold(strings.TrimRight(rest[loc[0]:loc[1]], "."), addr) {
			return true
		}
		rest = rest[loc[1]:]
	}
}

// MailMessageIDs lists the msg-ids a Message-ID, In-Reply-To or References header value names, in order and each
// once: RFC 5322 msg-ids "<left@right>" of at most maxLen octets, without spaces, controls or quotes. Comments and
// quoted strings are skipped with what they hold, and so is other text (a phrase an old mailer put in In-Reply-To).
// The values are the sender's claim. The work is linear in the value's length.
func MailMessageIDs(v string, maxLen int) []string {
	var out []string
	seen := map[string]bool{}
	for _, f := range strings.Fields(strings.NewReplacer("<", " <", ">", "> ").Replace(stripMailComments(v))) {
		if validMailMessageID(f, maxLen) && !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	return out
}

// stripMailComments replaces RFC 5322 comments (nested, with quoted-pairs) and quoted strings with a space. An
// unclosed one runs to the end of the value.
func stripMailComments(v string) string {
	var b strings.Builder
	depth, quoted, esc := 0, false, false
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case esc:
			esc = false
		case (quoted || depth > 0) && c == '\\':
			esc = true
		case quoted:
			quoted = c != '"'
		case c == '(':
			depth++
		case depth > 0:
			if c == ')' {
				depth--
			}
		case c == '"':
			quoted = true
		default:
			b.WriteByte(c)
			continue
		}
		b.WriteByte(' ')
	}
	return b.String()
}

// MailReferences bounds a References list to most ids: the first (the conversation's root) and the newest
// most-1 (the nearest ancestors), as RFC 5322 3.6.4 suggests trimming it. most below 1 keeps none.
func MailReferences(ids []string, most int) []string {
	if most < 1 || len(ids) == 0 {
		return nil
	}
	if len(ids) <= most {
		return ids
	}
	return append([]string{ids[0]}, ids[len(ids)-(most-1):]...)
}

// MailReplyReferences is a reply's References list (RFC 5322 3.6.4): the answered message's references (refs, root
// first, as a summary lists them), then its Message-ID (inReplyTo), each id once in its first place. Both mail
// connectors write it, one id a header line. The caller checks the ids; an empty inReplyTo is no reply: nil.
func MailReplyReferences(inReplyTo string, refs []string) []string {
	if inReplyTo == "" {
		return nil
	}
	out := make([]string, 0, len(refs)+1)
	seen := map[string]bool{inReplyTo: true}
	for _, id := range refs {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return append(out, inReplyTo)
}

func validMailMessageID(s string, maxLen int) bool {
	if len(s) < 5 || len(s) > maxLen || s[0] != '<' || s[len(s)-1] != '>' {
		return false
	}
	inner := s[1 : len(s)-1]
	at := strings.IndexByte(inner, '@')
	if at < 1 || at == len(inner)-1 {
		return false
	}
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if c <= 0x20 || c >= 0x7f || c == '<' || c == '>' || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}
