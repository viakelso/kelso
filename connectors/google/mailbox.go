package google

import (
	"io"
	"mime"
	"net/mail"
	"strings"

	"viakelso.com/kelso/connectors/kit"
)

// Reading address headers. Addresses are parsed with net/mail's strict RFC 5322 parser on the header as sent, so
// the structure (quoted names, commas, angle brackets) is read before encoded words are decoded, and a display name
// can never supply an address: `"Bank <security@bank.example>" <mallory@evil.example>` is mallory's mail.

// addressParser parses with the charsets decodeCharset knows. A display name in another charset is kept as sent
// (made valid UTF-8) rather than failing the parse, so an odd charset can't hide the address from sender rules.
var addressParser = &mail.AddressParser{WordDecoder: &mime.WordDecoder{
	CharsetReader: func(charset string, input io.Reader) (io.Reader, error) {
		b, err := io.ReadAll(io.LimitReader(input, 1<<20))
		if err != nil {
			return nil, err
		}
		s, _ := decodeCharset(b, charset)
		return strings.NewReader(s), nil
	},
}}

// rawHeader returns the first value of a header as sent, unfolded and in valid UTF-8, encoded words left alone.
func (p *gmailPart) rawHeader(name string) string {
	if p == nil {
		return ""
	}
	for _, h := range p.Headers {
		if strings.EqualFold(h.Name, name) {
			return strings.TrimSpace(strings.Map(func(r rune) rune {
				if r == '\r' || r == '\n' || r == '\t' {
					return ' '
				}
				return r
			}, strings.ToValidUTF8(h.Value, "�")))
		}
	}
	return ""
}

// mailboxOf reads a header that names one mailbox (From). Anything else (several addresses, a group, text that
// doesn't parse) gives an empty address with the decoded header text as the name, so the text is still screened
// and nobody is identified by it.
func mailboxOf(raw string, chars int) Mailbox {
	if raw == "" {
		return Mailbox{}
	}
	if !groupSyntax(raw) {
		if a, err := addressParser.Parse(raw); err == nil {
			if mb, ok := toMailbox(a); ok {
				return mb.cutName(chars)
			}
		}
	}
	return Mailbox{Name: oneLine(decodeWords(raw))}.cutName(chars)
}

// cutName cuts the display name to chars characters (the connection's max_body_chars), naming a cut in truncated.
func (mb Mailbox) cutName(chars int) Mailbox {
	mb.Name = cutText(mb.Name, chars, "name", &mb.Truncated)
	return mb
}

// mailboxesOf reads an address-list header (To, Cc, Reply-To), up to most addresses (the connection's
// max_recipients, so a message one may send reads back whole), and how many addresses the header has. Groups
// contribute their members. A list that doesn't parse becomes one entry with an empty address and the header text
// as its name. Names are at most chars characters (cutName).
func mailboxesOf(raw string, most, chars int) ([]Mailbox, int) {
	out := []Mailbox{}
	if raw == "" {
		return out, 0
	}
	list, err := addressParser.ParseList(raw)
	if err != nil {
		return append(out, Mailbox{Name: oneLine(decodeWords(raw))}.cutName(chars)), 1
	}
	for _, a := range list {
		if len(out) >= most {
			break
		}
		mb, ok := toMailbox(a)
		if !ok {
			return []Mailbox{Mailbox{Name: oneLine(decodeWords(raw))}.cutName(chars)}, 1
		}
		out = append(out, mb.cutName(chars))
	}
	return out, len(list)
}

// addressField reads an address-list header into a field of an output (mailboxesOf), recording in t a cut at most.
// An empty list is nil when optional, so an optional field is left out.
func addressField(raw string, most, chars int, field string, optionalField bool, t *kit.Truncated) []Mailbox {
	ms, total := mailboxesOf(raw, most, chars)
	if total > len(ms) {
		t.Cut(field, total)
	}
	if optionalField {
		return optional(ms)
	}
	return ms
}

// toMailbox checks a parsed address: one "@", no spaces, controls or brackets; the name cleaned to one line and
// checked for another address whole (a reader cuts it after: cutName).
func toMailbox(a *mail.Address) (Mailbox, bool) {
	addr := strings.ToLower(a.Address)
	at := strings.LastIndexByte(addr, '@')
	if at < 1 || at == len(addr)-1 || len(addr) > maxLocalPart+1+maxDomain {
		return Mailbox{}, false
	}
	for _, r := range addr {
		if r <= ' ' || r == 0x7f || r == '<' || r == '>' || r == '"' || r == '\\' || r == ',' || r == ';' {
			return Mailbox{}, false
		}
	}
	mb := Mailbox{Name: oneLine(a.Name), Address: addr}
	mb.NameShowsOtherAddress = showsOtherAddress(mb.Name, addr)
	return mb, true
}

// groupSyntax reports a ":" or ";" outside quoted strings and angle brackets: an RFC 5322 group, which names no
// single sender.
func groupSyntax(s string) bool {
	quoted, esc, angle := false, false, false
	for _, r := range s {
		switch {
		case esc:
			esc = false
		case quoted && r == '\\':
			esc = true
		case r == '"':
			quoted = !quoted
		case quoted:
		case r == '<':
			angle = true
		case r == '>':
			angle = false
		case !angle && (r == ':' || r == ';'):
			return true
		}
	}
	return false
}

// showsOtherAddress reports whether a display name contains something shaped like a mail address that differs from
// addr (case-insensitive), or an "@" look-alike character at all (recipient and sender look-alikes). The mail
// connector reads names the same way (kit.MailNameShowsOtherAddress).
func showsOtherAddress(name, addr string) bool { return kit.MailNameShowsOtherAddress(name, addr) }
