package google

import (
	"encoding/base64"
	"errors"
	"io"
	"mime"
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
	Links  []string   // link targets of an HTML body, in order, without duplicates, at most kit.MailLinks
	// LinksTotal counts the HTML body's distinct link targets, those past kit.MailLinks too.
	LinksTotal int
}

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

// htmlText is the reading of an HTML body (kit.MailHTML).
func htmlText(s string) body {
	h := kit.MailHTML(s)
	return body{Text: h.Text, From: bodyHTML, Hidden: h.Hidden, Links: h.Links, LinksTotal: h.LinksTotal}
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
