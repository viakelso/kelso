package files

import (
	"bytes"
	"encoding/binary"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// Text-likeness (25 Text-like files go through the pipeline). A file is text-like when its declared type is a
// text type, or its leading bytes decode as text: UTF-8, or UTF-16 or UTF-32 with a byte order mark, after any
// binary magic prefix (%PDF-, NUL bytes). A text-like file is screened as text whatever its class.

// Encoding is how a text-like file's bytes decode.
type Encoding string

// Encodings.
const (
	EncUTF8    Encoding = "utf-8"
	EncUTF16LE Encoding = "utf-16le"
	EncUTF16BE Encoding = "utf-16be"
	EncUTF32LE Encoding = "utf-32le"
	EncUTF32BE Encoding = "utf-32be"
)

// bom returns the encoding a byte order mark at the start of b names, and the mark's length; "" without one.
// UTF-32LE is checked before UTF-16LE, whose mark it starts with.
func bom(b []byte) (Encoding, int) {
	switch {
	case bytes.HasPrefix(b, []byte{0xEF, 0xBB, 0xBF}):
		return EncUTF8, 3
	case bytes.HasPrefix(b, []byte{0xFF, 0xFE, 0x00, 0x00}):
		return EncUTF32LE, 4
	case bytes.HasPrefix(b, []byte{0x00, 0x00, 0xFE, 0xFF}):
		return EncUTF32BE, 4
	case bytes.HasPrefix(b, []byte{0xFF, 0xFE}):
		return EncUTF16LE, 2
	case bytes.HasPrefix(b, []byte{0xFE, 0xFF}):
		return EncUTF16BE, 2
	}
	return "", 0
}

// maxControlPerMille bounds the control characters (other than tab, newline, carriage return, form feed,
// vertical tab and escape) a text may hold, per thousand runes.
const maxControlPerMille = 5

// textEncoding reports how b decodes as text, or "" when it doesn't: a byte order mark names the encoding
// (the rest must decode under it), else b must be UTF-8. truncated says b is a head cut at an arbitrary byte, so
// an incomplete last character is allowed. A NUL is never text.
func textEncoding(b []byte, truncated bool) Encoding {
	enc, n := bom(b)
	if enc == "" {
		enc = EncUTF8
	}
	s, ok := decode(b[n:], enc, truncated)
	if !ok {
		return ""
	}
	control, total := 0, 0
	for _, r := range s {
		total++
		switch {
		case r == 0:
			return ""
		case r == '\t' || r == '\n' || r == '\r' || r == '\f' || r == '\v' || r == 0x1b:
		case r < 0x20 || r == 0x7f || r >= 0x80 && r < 0xa0:
			control++
		}
	}
	if control*1000 > max(total, 1)*maxControlPerMille {
		return ""
	}
	return enc
}

// decode decodes b strictly under enc: ok is false for an invalid sequence (an unpaired surrogate, a code point
// over U+10FFFF, invalid UTF-8), except, when truncated, an incomplete last character.
func decode(b []byte, enc Encoding, truncated bool) (string, bool) {
	switch enc {
	case EncUTF8:
		if utf8.Valid(b) {
			return string(b), true
		}
		if truncated {
			for cut := 1; cut <= 3 && cut <= len(b); cut++ {
				if utf8.Valid(b[:len(b)-cut]) && !utf8.FullRune(b[len(b)-cut:]) {
					return string(b[:len(b)-cut]), true
				}
			}
		}
		return "", false
	case EncUTF16LE, EncUTF16BE:
		if len(b)%2 == 1 {
			if !truncated {
				return "", false
			}
			b = b[:len(b)-1]
		}
		order := binary.ByteOrder(binary.LittleEndian)
		if enc == EncUTF16BE {
			order = binary.BigEndian
		}
		units := make([]uint16, len(b)/2)
		for i := range units {
			units[i] = order.Uint16(b[2*i:])
		}
		if truncated && len(units) > 0 && utf16.IsSurrogate(rune(units[len(units)-1])) &&
			units[len(units)-1] < 0xDC00 {
			units = units[:len(units)-1] // a high surrogate cut from its pair
		}
		var sb strings.Builder
		for i := 0; i < len(units); i++ {
			u := rune(units[i])
			switch {
			case u >= 0xD800 && u < 0xDC00 && i+1 < len(units) && units[i+1] >= 0xDC00 && units[i+1] < 0xE000:
				sb.WriteRune(utf16.DecodeRune(u, rune(units[i+1])))
				i++
			case utf16.IsSurrogate(u):
				return "", false
			default:
				sb.WriteRune(u)
			}
		}
		return sb.String(), true
	case EncUTF32LE, EncUTF32BE:
		if len(b)%4 != 0 {
			if !truncated {
				return "", false
			}
			b = b[:len(b)-len(b)%4]
		}
		order := binary.ByteOrder(binary.LittleEndian)
		if enc == EncUTF32BE {
			order = binary.BigEndian
		}
		var sb strings.Builder
		for i := 0; i+4 <= len(b); i += 4 {
			u := order.Uint32(b[i:])
			if u > unicode.MaxRune || u >= 0xD800 && u < 0xE000 {
				return "", false
			}
			sb.WriteRune(rune(u))
		}
		return sb.String(), true
	}
	return "", false
}

// DecodeText decodes a whole text-like file for screening: the byte order mark names the encoding (UTF-8
// without one), it is removed, and any invalid sequence becomes U+FFFD. It never fails.
func DecodeText(b []byte) string {
	enc, n := bom(b)
	if enc == "" || enc == EncUTF8 {
		return strings.ToValidUTF8(string(b[n:]), "\uFFFD")
	}
	if s, ok := decode(b[n:], enc, false); ok {
		return s
	}
	// Invalid under its own mark: decode leniently, unit by unit.
	var sb strings.Builder
	rest := b[n:]
	switch enc {
	case EncUTF16LE, EncUTF16BE:
		for len(rest) >= 2 {
			s, ok := decode(rest[:2], enc, false)
			if !ok {
				s = "\uFFFD"
			}
			sb.WriteString(s)
			rest = rest[2:]
		}
	default:
		for len(rest) >= 4 {
			s, ok := decode(rest[:4], enc, false)
			if !ok {
				s = "\uFFFD"
			}
			sb.WriteString(s)
			rest = rest[4:]
		}
	}
	if len(rest) > 0 {
		sb.WriteString("\uFFFD")
	}
	return sb.String()
}

// magicPrefix is how many leading bytes of a head are a binary magic that text may follow: %PDF- (and the rest of
// its header line), or a run of NUL bytes.
func magicPrefix(head []byte) int {
	if bytes.HasPrefix(head, []byte("%PDF-")) {
		return len("%PDF-")
	}
	n := 0
	for n < len(head) && head[n] == 0 {
		n++
	}
	return n
}

// runSpace reports whether r is white space that continues a printable run, as strings(1) -w keeps it: tab, line
// feed, carriage return and form feed. A line break inside a run must not split "code is\n482913" in two and leave the
// code in a run too short to scan.
func runSpace(r rune) bool { return r == '\t' || r == '\n' || r == '\r' || r == '\f' }

// printableRunMin is the length (in characters) from which a printable run inside a binary file is scanned.
const printableRunMin = 8

// PrintableRuns returns the printable runs of a binary file (25 Binary files): runs of at least printableRunMin
// printable UTF-8 characters, and of printable UTF-16LE characters (a byte and a NUL), each as a string. Detectors run
// over them, so plaintext a binary file carries (an OTP after a few non-text bytes, a PNG tEXt chunk, an uncompressed
// PDF stream) is found.
func PrintableRuns(b []byte) []string {
	var out []string
	// UTF-8 runs.
	start := -1
	count := 0
	flush := func(end int) {
		if start >= 0 && count >= printableRunMin {
			out = append(out, string(b[start:end]))
		}
		start, count = -1, 0
	}
	for i := 0; i < len(b); {
		r, size := utf8.DecodeRune(b[i:])
		if r != utf8.RuneError && (unicode.IsPrint(r) || runSpace(r)) {
			if start < 0 {
				start = i
			}
			count++
		} else {
			flush(i)
		}
		i += size
	}
	flush(len(b))
	// UTF-16LE runs: printable ASCII and Latin-1 characters each followed by a NUL, at either alignment.
	for align := 0; align < 2; align++ {
		var sb strings.Builder
		n := 0
		end := func() {
			if n >= printableRunMin {
				out = append(out, sb.String())
			}
			sb.Reset()
			n = 0
		}
		for i := align; i+1 < len(b); i += 2 {
			u := rune(binary.LittleEndian.Uint16(b[i:]))
			if u >= 0x20 && u < 0x7f || u >= 0xa0 && u < 0x100 || runSpace(u) {
				sb.WriteRune(u)
				n++
				continue
			}
			end()
		}
		end()
	}
	return out
}
