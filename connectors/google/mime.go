package google

import (
	"encoding/base64"
	"errors"
	"html"
	"io"
	"mime"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"viakelso.com/kelso/connectors/kit"
)

// This file reads the Gmail API's MIME part tree (headers, the readable body) and writes the plain RFC 5322
// messages that google.message.send sends. Everything here is pure: no I/O, no panics on any input. Service data
// is untrusted, so header values copied from it are cleaned, and every value an agent supplies is checked so it can
// never add a header or a MIME part of its own.

// gmailHeader is one header of a Gmail message part.
type gmailHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// gmailBody is the body of a Gmail message part: base64url data, or an attachment id for large parts.
type gmailBody struct {
	Size         int    `json:"size"`
	Data         string `json:"data"`
	AttachmentID string `json:"attachmentId"`
}

// gmailPart is a node of a Gmail message's MIME tree (users.messages payload).
type gmailPart struct {
	PartID   string        `json:"partId"`
	MimeType string        `json:"mimeType"`
	Filename string        `json:"filename"`
	Headers  []gmailHeader `json:"headers"`
	Body     gmailBody     `json:"body"`
	Parts    []gmailPart   `json:"parts"`
}

// maxPartDepth bounds how deep the part tree is walked. Real mail nests a few levels; a hostile tree deeper than
// this is read only down to it.
const maxPartDepth = 32

// header returns the first value of a header (case-insensitive name), decoded and on one line, and whether the
// header was present.
func (p *gmailPart) header(name string) (string, bool) {
	if p == nil {
		return "", false
	}
	for _, h := range p.Headers {
		if strings.EqualFold(h.Name, name) {
			return oneLine(decodeWords(h.Value)), true
		}
	}
	return "", false
}

// headerValue is header without the presence flag.
func (p *gmailPart) headerValue(name string) string {
	v, _ := p.header(name)
	return v
}

// oneLine makes a header value safe to show and to reuse: invalid UTF-8 is replaced, line breaks and other control
// characters become spaces (folded headers unfold to one line), and the ends are trimmed.
func oneLine(s string) string {
	s = strings.ToValidUTF8(s, "�")
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, s))
}

// wordDecoder decodes RFC 2047 encoded words in UTF-8, US-ASCII, ISO-8859-1 and Windows-1252.
var wordDecoder = &mime.WordDecoder{CharsetReader: func(charset string, input io.Reader) (io.Reader, error) {
	b, err := io.ReadAll(io.LimitReader(input, 1<<20))
	if err != nil {
		return nil, err
	}
	s, ok := decodeCharset(b, charset)
	if !ok {
		return nil, errors.New("unsupported charset")
	}
	return strings.NewReader(s), nil
}}

// decodeWords decodes RFC 2047 encoded words ("=?UTF-8?B?…?=") in a header value. The Gmail API decodes most of
// them already; some messages still carry them. A value that doesn't decode is returned as it is.
func decodeWords(v string) string {
	if !strings.Contains(v, "=?") {
		return v
	}
	d, err := wordDecoder.DecodeHeader(v)
	if err != nil {
		return v
	}
	return d
}

// win1252 maps the bytes 0x80–0x9F of Windows-1252 (the rest equals ISO-8859-1). 0 marks an undefined byte.
var win1252 = [32]rune{
	0x20AC, 0, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0, 0x017D, 0,
	0, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0, 0x017E, 0x0178,
}

// decodeCharset converts text in a charset to valid UTF-8. It knows UTF-8, US-ASCII, ISO-8859-1 and Windows-1252
// (the charsets of nearly all mail); ok is false for any other, and the bytes are then read as UTF-8 with invalid
// sequences replaced.
func decodeCharset(b []byte, charset string) (string, bool) {
	switch strings.ToLower(strings.Trim(strings.TrimSpace(charset), `"`)) {
	case "", "utf-8", "utf8", "us-ascii", "ascii":
		return strings.ToValidUTF8(string(b), "�"), true
	case "iso-8859-1", "iso8859-1", "latin1", "latin-1", "l1":
		var sb strings.Builder
		sb.Grow(len(b))
		for _, c := range b {
			sb.WriteRune(rune(c))
		}
		return sb.String(), true
	case "windows-1252", "cp1252":
		var sb strings.Builder
		sb.Grow(len(b))
		for _, c := range b {
			switch {
			case c >= 0x80 && c <= 0x9F && win1252[c-0x80] != 0:
				sb.WriteRune(win1252[c-0x80])
			case c >= 0x80 && c <= 0x9F:
				sb.WriteRune(utf8.RuneError)
			default:
				sb.WriteRune(rune(c))
			}
		}
		return sb.String(), true
	case "utf-16", "utf16":
		return decodeUTF16(b, true), true
	case "utf-16be", "utf16be":
		return decodeUTF16(b, true), true
	case "utf-16le", "utf16le":
		return decodeUTF16(b, false), true
	}
	return strings.ToValidUTF8(string(b), "�"), false
}

// decodeUTF16 decodes UTF-16 in the given byte order; a byte-order mark overrides it and is dropped. Unpaired
// surrogates and an odd trailing byte become U+FFFD.
func decodeUTF16(b []byte, bigEndian bool) string {
	if len(b) >= 2 && b[0] == 0xFE && b[1] == 0xFF {
		b, bigEndian = b[2:], true
	} else if len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE {
		b, bigEndian = b[2:], false
	}
	units := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		if bigEndian {
			units = append(units, uint16(b[i])<<8|uint16(b[i+1]))
		} else {
			units = append(units, uint16(b[i+1])<<8|uint16(b[i]))
		}
	}
	s := string(utf16.Decode(units))
	if len(b)%2 == 1 {
		s += "�"
	}
	return s
}

// decodeData decodes a Gmail body: base64url, with or without padding. Standard base64 is accepted too.
func decodeData(s string) ([]byte, bool) {
	s = strings.TrimRight(strings.TrimSpace(s), "=")
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, true
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, true
	}
	return nil, false
}

// isAttachment reports whether a part is an attachment (named, stored apart, or marked as one) rather than body.
func (p *gmailPart) isAttachment() bool {
	if strings.HasPrefix(strings.ToLower(p.MimeType), "multipart/") {
		return false
	}
	if p.Filename != "" || p.Body.AttachmentID != "" {
		return true
	}
	disp, _, _ := mime.ParseMediaType(p.headerValue("Content-Disposition"))
	return disp == "attachment"
}

// charset returns the charset parameter of a part's Content-Type, "" when there is none.
func (p *gmailPart) charset() string {
	_, params, err := mime.ParseMediaType(p.headerValue("Content-Type"))
	if err != nil {
		return ""
	}
	return params["charset"]
}

// bodySource says which part of a message a body came from.
type bodySource string

const (
	bodyPlain       bodySource = "plain"
	bodyHTML        bodySource = "html"
	bodyNone        bodySource = "none"
	bodyUnsupported bodySource = "unsupported_charset"
)

// body is the readable content of a message.
type body struct {
	Text   string     // visible text, "\n" line ends
	From   bodySource // where Text came from
	Hidden string     // text of hidden or tiny HTML elements, kept apart from Text (HTML bodies only)
	Links  []string   // link targets of an HTML body, in order, without duplicates, at most maxLinks
	// LinksTotal counts the HTML body's distinct link targets, those past maxLinks too.
	LinksTotal int
}

// Caps on what an HTML body yields besides its text.
const (
	maxLinks   = 100
	maxLinkLen = 2048
	maxOpen    = 512 // open elements tracked
)

// bodyText returns the readable body of a message: its text/plain parts, or else its text/html parts as text, with
// hidden text and link targets apart. Attachments are left out. A body in a charset decodeCharset doesn't know is
// not guessed at: it comes back empty, marked unsupported_charset.
func bodyText(payload *gmailPart) body {
	if payload == nil {
		return body{From: bodyNone}
	}
	var plain, htm []string
	unsupported := false
	var walk func(p *gmailPart, depth int)
	walk = func(p *gmailPart, depth int) {
		if depth > maxPartDepth || p.isAttachment() {
			return
		}
		mt, _, _ := mime.ParseMediaType(p.MimeType)
		if mt == "" {
			mt = strings.ToLower(strings.TrimSpace(p.MimeType))
		}
		if mt == "text/plain" || mt == "text/html" {
			if b, ok := decodeData(p.Body.Data); ok && len(b) > 0 {
				s, known := decodeCharset(b, p.charset())
				switch {
				case !known:
					unsupported = true
				case mt == "text/plain":
					plain = append(plain, s)
				default:
					htm = append(htm, s)
				}
			}
		}
		for i := range p.Parts {
			walk(&p.Parts[i], depth+1)
		}
	}
	walk(payload, 0)
	switch {
	case len(plain) > 0:
		return body{Text: cleanText(strings.Join(plain, "\n\n")), From: bodyPlain}
	case len(htm) > 0:
		h := htmlText(strings.Join(htm, "\n"))
		h.Text, h.Hidden = cleanText(h.Text), cleanText(h.Hidden)
		return h
	case unsupported:
		return body{From: bodyUnsupported}
	}
	return body{From: bodyNone}
}

// cleanText normalises line ends, replaces control characters other than new line and tab with spaces and trims.
func cleanText(s string) string {
	s = strings.Map(func(r rune) rune {
		if r != '\n' && r != '\t' && (unicode.IsControl(r) || r == '\u2028' || r == '\u2029') {
			return ' '
		}
		return r
	}, normalizeNewlines(s))
	return strings.TrimSpace(s)
}

// normalizeNewlines turns CRLF and lone CR into LF.
func normalizeNewlines(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n")
}

var (
	reHTMLDrop = []*regexp.Regexp{
		regexp.MustCompile(`(?s)<!--.*?-->`),
		regexp.MustCompile(`(?is)<script\b.*?</script\s*>`),
		regexp.MustCompile(`(?is)<style\b.*?</style\s*>`),
		regexp.MustCompile(`(?is)<head\b.*?</head\s*>`),
		regexp.MustCompile(`(?is)<title\b.*?</title\s*>`),
		regexp.MustCompile(`(?is)<template\b.*?</template\s*>`),
	}
	reSpaceBeforeNL = regexp.MustCompile(`[ \t\x{a0}]+\n`)
	reManyNL        = regexp.MustCompile(`\n{3,}`)
	reTagName       = regexp.MustCompile(`^/?([A-Za-z][A-Za-z0-9-]*)`)
	reHref          = regexp.MustCompile(`(?is)\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	reHiddenAttr    = regexp.MustCompile(`(?i)(?:^|\s)(?:hidden(?:\s|=|$)|aria-hidden\s*=\s*["']?true)`)
	reStyle         = regexp.MustCompile(`(?is)\bstyle\s*=\s*(?:"([^"]*)"|'([^']*)')`)
	reHiddenStyle   = regexp.MustCompile(`(?i)display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?\s*(?:;|$|!)|font-size\s*:\s*(?:0|0?\.\d+|1)(?:px|pt|em|rem|%)?\s*(?:;|$|!)|(?:max-)?(?:height|width)\s*:\s*0(?:px)?\s*(?:;|$|!)`)
)

// voidElements have no end tag.
var voidElements = map[string]bool{"area": true, "base": true, "br": true, "col": true, "embed": true, "hr": true,
	"img": true, "input": true, "link": true, "meta": true, "source": true, "track": true, "wbr": true}

// blockEnds end a line.
var blockEnds = map[string]bool{"p": true, "div": true, "li": true, "tr": true, "h1": true, "h2": true, "h3": true,
	"h4": true, "h5": true, "h6": true, "blockquote": true, "table": true, "ul": true, "ol": true, "pre": true,
	"section": true, "article": true}

// htmlText turns an HTML body into text. It is a reading aid, not a sanitiser, and keeps two signals the content
// pipeline uses (10 Item classes, injection screening): text in hidden or tiny elements (display:none,
// visibility:hidden, opacity:0, font-size up to 1px, zero height or width, the hidden attribute) goes to Hidden
// instead of the text, and link targets go to Links (the text keeps the link's words only). Comments, scripts,
// styles and the head go; line breaks and block ends become new lines; entities are decoded.
func htmlText(s string) body {
	s = normalizeNewlines(strings.ToValidUTF8(s, "\uFFFD"))
	for _, re := range reHTMLDrop {
		s = re.ReplaceAllString(s, "")
	}
	type open struct {
		name   string
		hidden bool
	}
	var stack []open
	var text, hidden strings.Builder
	links := []string{}
	seen := map[string]bool{}
	total := 0
	isHidden := func() bool { return len(stack) > 0 && stack[len(stack)-1].hidden }
	emit := func(t string) {
		if t == "" {
			return
		}
		if isHidden() {
			hidden.WriteString(t)
		} else {
			text.WriteString(t)
		}
	}
	// One pass. A tag ends at the next ">" (quotes are not tracked, so a hostile body can't make the scan
	// quadratic); a "<" with no ">" after it is text.
	for pos := 0; pos < len(s); {
		i := strings.IndexByte(s[pos:], '<')
		if i < 0 {
			emit(html.UnescapeString(s[pos:]))
			break
		}
		emit(html.UnescapeString(s[pos : pos+i]))
		pos += i
		m := reTagName.FindStringSubmatch(s[pos+1 : min(len(s), pos+1+64)])
		end := -1
		if m != nil {
			end = strings.IndexByte(s[pos:], '>')
		}
		if end < 0 {
			emit("<")
			pos++
			continue
		}
		tag := s[pos+1 : pos+end]
		attrs := tag[len(m[0]):]
		pos += end + 1
		name := strings.ToLower(m[1])
		if strings.HasPrefix(tag, "/") {
			if blockEnds[name] {
				emit("\n")
			}
			for j := len(stack) - 1; j >= 0; j-- {
				if stack[j].name == name {
					stack = stack[:j]
					break
				}
			}
			continue
		}
		switch name {
		case "br":
			emit("\n")
		case "li":
			emit("• ")
		case "a":
			if h := reHref.FindStringSubmatch(attrs); h != nil {
				u := strings.TrimSpace(html.UnescapeString(h[1] + h[2] + h[3]))
				if len(u) <= maxLinkLen && !seen[u] && linkScheme(u) {
					seen[u] = true
					total++
					if len(links) < maxLinks {
						links = append(links, u)
					}
				}
			}
		}
		if voidElements[name] || strings.HasSuffix(tag, "/") {
			continue
		}
		h := isHidden() || reHiddenAttr.MatchString(attrs)
		if st := reStyle.FindStringSubmatch(attrs); st != nil && reHiddenStyle.MatchString(html.UnescapeString(st[1]+st[2])) {
			h = true
		}
		if len(stack) < maxOpen {
			stack = append(stack, open{name: name, hidden: h})
		} else if h {
			stack[len(stack)-1].hidden = true // too deep to track: err on the side of hidden
		}
	}
	tidy := func(t string) string {
		t = strings.ReplaceAll(t, "\u00a0", " ")
		t = reSpaceBeforeNL.ReplaceAllString(t, "\n")
		return strings.TrimSpace(reManyNL.ReplaceAllString(t, "\n\n"))
	}
	out := body{Text: tidy(text.String()), From: bodyHTML, Hidden: tidy(hidden.String()), LinksTotal: total}
	if len(links) > 0 {
		out.Links = links
	}
	return out
}

// linkScheme reports whether a link target is one a reader would follow (http, https or mailto).
func linkScheme(u string) bool {
	l := strings.ToLower(u)
	return strings.HasPrefix(l, "https://") || strings.HasPrefix(l, "http://") || strings.HasPrefix(l, "mailto:")
}

// htmlToText returns only the visible text of an HTML body (htmlText).
func htmlToText(s string) string { return cleanText(htmlText(s).Text) }

// cutText is s cut to n characters (truncateRunes) as field of an output, recording a cut in t with the text's
// length in characters.
func cutText(s string, n int, field string, t *kit.Truncated) string {
	out, cut := truncateRunes(s, n)
	if cut {
		t.Cut(field, utf8.RuneCountInString(s))
	}
	return out
}

// truncateRunes cuts s to at most n runes and reports whether it cut.
func truncateRunes(s string, n int) (string, bool) {
	if n <= 0 || utf8.RuneCountInString(s) <= n {
		return s, false
	}
	i := 0
	for j := range s {
		if i == n {
			return s[:j], true
		}
		i++
	}
	return s, false
}
