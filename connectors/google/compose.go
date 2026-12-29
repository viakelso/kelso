package google

import (
	"encoding/base64"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Address limits (RFC 5321 for the address, our own cap for the display name).
const (
	maxLocalPart   = 64
	maxDomain      = 253
	maxLabel       = 63
	maxDisplayName = 200
	maxSubject     = 500 // runes; keeps the Subject line under RFC 5322's 998 octets when it is ASCII
	maxMessageID   = 900
)

// address is one checked mail address: an optional display name and the bare address.
type address struct {
	Name string
	Addr string
}

// errAddress is returned for anything that is not a plain mail address. It never quotes the input.
var errAddress = errors.New("not a mail address like ann@example.com or Ann <ann@example.com>")

// parseAddress reads "ann@example.com", "<ann@example.com>", "Ann <ann@example.com>" or "\"Doe, Ann\"
// <ann@example.com>". It is strict on purpose: the address must be ASCII (no internationalised addresses, so
// look-alike characters can't hide a recipient), a dot-atom local part and a host name with at least two labels; the
// display name may be any printable Unicode without quotes, angle brackets, backslashes or format characters (no
// bidirectional overrides). Groups, comments and routes are refused.
func parseAddress(s string) (address, error) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > maxDisplayName*4+maxLocalPart+maxDomain+8 || !utf8.ValidString(s) {
		return address{}, errAddress
	}
	var a address
	if open := strings.IndexByte(s, '<'); open >= 0 {
		if !strings.HasSuffix(s, ">") || strings.Count(s, "<") != 1 || strings.Count(s, ">") != 1 {
			return address{}, errAddress
		}
		a.Addr = s[open+1 : len(s)-1]
		name := strings.TrimSpace(s[:open])
		if len(name) >= 2 && name[0] == '"' && name[len(name)-1] == '"' {
			name = name[1 : len(name)-1]
		}
		if !validDisplayName(name) {
			return address{}, errAddress
		}
		a.Name = strings.TrimSpace(name)
	} else {
		a.Addr = s
	}
	if !validAddr(a.Addr) {
		return address{}, errAddress
	}
	return a, nil
}

// canonical is the form policy compares: the bare address in lower case.
func (a address) canonical() string { return strings.ToLower(a.Addr) }

func validDisplayName(s string) bool {
	if utf8.RuneCountInString(s) > maxDisplayName {
		return false
	}
	for _, r := range s {
		switch {
		case r == '"' || r == '\\' || r == '<' || r == '>':
			return false
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' || r == utf8.RuneError:
			return false
		}
	}
	return true
}

func validAddr(s string) bool {
	at := strings.IndexByte(s, '@')
	if at < 1 || at != strings.LastIndexByte(s, '@') {
		return false
	}
	local, domain := s[:at], s[at+1:]
	if len(local) > maxLocalPart || len(domain) > maxDomain {
		return false
	}
	for _, atom := range strings.Split(local, ".") {
		if atom == "" {
			return false
		}
		for i := 0; i < len(atom); i++ {
			if !atext(atom[i]) {
				return false
			}
		}
	}
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return false
	}
	for i, l := range labels {
		if l == "" || len(l) > maxLabel || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		digits := true
		for j := 0; j < len(l); j++ {
			c := l[j]
			if !alnum(c) && c != '-' {
				return false
			}
			if c < '0' || c > '9' {
				digits = false
			}
		}
		if i == len(labels)-1 && digits {
			return false // a top-level domain is never all digits (rules out bare IPv4 literals)
		}
	}
	return true
}

// alnum reports whether c is an ASCII letter or digit.
func alnum(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' }

// atext reports whether c is an RFC 5322 atext character.
func atext(c byte) bool {
	return alnum(c) || strings.IndexByte("!#$%&'*+-/=?^_`{|}~", c) >= 0
}

// String renders the address for a header: the name as a quoted string, or as an RFC 2047 encoded word when it is
// not printable ASCII.
func (a address) String() string {
	if a.Name == "" {
		return a.Addr
	}
	return encodePhrase(a.Name) + " <" + a.Addr + ">"
}

// encodePhrase renders a display name: a quoted string for printable ASCII without "=?", else encoded words.
func encodePhrase(s string) string {
	if printableASCII(s) && !strings.Contains(s, "=?") {
		return `"` + s + `"` // validDisplayName refused quotes and backslashes
	}
	return encodeWords(s)
}

func printableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// encodeText renders an unstructured header value (Subject): itself when it is printable ASCII and could not be
// read as an encoded word, else RFC 2047 encoded words.
func encodeText(s string) string {
	if printableASCII(s) && !strings.Contains(s, "=?") {
		return s
	}
	return encodeWords(s)
}

// maxWordBytes is how many UTF-8 bytes one encoded word carries: "=?UTF-8?B?" + 60 base64 characters + "?=" stays
// within RFC 2047's 75 characters.
const maxWordBytes = 45

// encodeWords renders s as RFC 2047 "B" encoded words, always (mime.BEncoding leaves ASCII alone, which would let
// a literal "=?…?=" in the input be read as an encoded word). Words split at rune boundaries and are separated by
// one space, which a reader drops between adjacent encoded words.
func encodeWords(s string) string {
	var words []string
	for s != "" {
		n := 0
		for n < len(s) {
			_, size := utf8.DecodeRuneInString(s[n:])
			if n+size > maxWordBytes {
				break
			}
			n += size
		}
		words = append(words, "=?UTF-8?B?"+base64.StdEncoding.EncodeToString([]byte(s[:n]))+"?=")
		s = s[n:]
	}
	return strings.Join(words, " ")
}

// fold puts every space-separated encoded word on its own continuation line, so no header line grows past RFC
// 5322's limit. Values that aren't encoded words are left as they are.
func fold(v string) string {
	if !strings.HasPrefix(v, "=?") && !strings.Contains(v, " =?") {
		return v
	}
	return strings.ReplaceAll(v, "?= =?", "?=\r\n =?")
}

// checkSubject refuses a subject that would change the message's structure.
func checkSubject(s string) error {
	if !utf8.ValidString(s) || utf8.RuneCountInString(s) > maxSubject {
		return errors.New("subject is too long or not UTF-8")
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			return errors.New("subject must be one line without control or format characters")
		}
	}
	return nil
}

// validMessageID reports whether s is one RFC 5322 msg-id, "<left@right>", without spaces or controls.
func validMessageID(s string) bool {
	if len(s) < 5 || len(s) > maxMessageID || s[0] != '<' || s[len(s)-1] != '>' {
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

// draft is a message to send: checked recipients, subject, text body and the reply headers.
type draft struct {
	To, Cc, Bcc []address
	Subject     string
	Body        string
	InReplyTo   string   // a msg-id or ""
	References  []string // the References header's ids, root first, ending in InReplyTo (kit.MailReplyReferences)
}

// rfc5322 renders the draft as an RFC 5322 message with CRLF line ends and a base64 UTF-8 text/plain body. Gmail
// fills From, Date and Message-ID. The output is deterministic, so a write's exact request can be hashed and
// approved before it is sent.
func (d draft) rfc5322() ([]byte, error) {
	head, err := d.headers()
	if err != nil {
		return nil, err
	}
	return []byte(head + "MIME-Version: 1.0\r\n" + d.textPart()), nil
}

// headers renders the draft's address and subject headers (and the reply headers), each line ending in CRLF.
func (d draft) headers() (string, error) {
	if err := checkSubject(d.Subject); err != nil {
		return "", err
	}
	if d.InReplyTo != "" && !validMessageID(d.InReplyTo) {
		return "", errors.New("in_reply_to is not a Message-ID like <id@host>")
	}
	for _, id := range d.References {
		if !validMessageID(id) {
			return "", errors.New("references holds an id that is not a Message-ID like <id@host>")
		}
	}
	if len(d.To)+len(d.Cc)+len(d.Bcc) == 0 {
		return "", errors.New("no recipients")
	}
	var b strings.Builder
	list := func(name string, as []address) {
		if len(as) == 0 {
			return
		}
		b.WriteString(name + ": ")
		for i, a := range as {
			if i > 0 {
				b.WriteString(",\r\n ")
			}
			b.WriteString(fold(a.String()))
		}
		b.WriteString("\r\n")
	}
	list("To", d.To)
	list("Cc", d.Cc)
	list("Bcc", d.Bcc)
	b.WriteString("Subject: " + fold(encodeText(d.Subject)) + "\r\n")
	if d.InReplyTo != "" {
		refs := d.References
		if len(refs) == 0 {
			refs = []string{d.InReplyTo}
		}
		// One id a line: an id is at most maxMessageID (900) octets, so every line stays inside RFC 5322's 998.
		b.WriteString("In-Reply-To: " + d.InReplyTo + "\r\nReferences: " + strings.Join(refs, "\r\n ") + "\r\n")
	}
	return b.String(), nil
}

// textPart renders the body as a base64 UTF-8 text/plain entity: its Content-Type and Content-Transfer-Encoding
// headers, a blank line and the lines of base64, each ending in CRLF.
func (d draft) textPart() string {
	var b strings.Builder
	b.WriteString("Content-Type: text/plain; charset=\"UTF-8\"\r\nContent-Transfer-Encoding: base64\r\n\r\n")
	body := strings.ReplaceAll(normalizeNewlines(strings.ToValidUTF8(d.Body, "\uFFFD")), "\n", "\r\n")
	enc := base64.StdEncoding.EncodeToString([]byte(body))
	for len(enc) > 76 {
		b.WriteString(enc[:76] + "\r\n")
		enc = enc[76:]
	}
	if enc != "" {
		b.WriteString(enc + "\r\n")
	}
	return b.String()
}

// encodeRaw encodes a message for the raw field of users.messages.send: base64url with padding.
func encodeRaw(msg []byte) string { return base64.URLEncoding.EncodeToString(msg) }
