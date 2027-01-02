package mail

// MIME text helpers, shared in substance with the Google connector (connectors may not import each other): header
// decoding and charsets. Everything here is pure and never panics on any input.

import (
	"errors"
	"io"
	"mime"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"viakelso.com/kelso/connectors/kit"
)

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
