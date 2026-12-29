package files

import (
	"bytes"
	"net/http"
	"strings"

	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/policy"
)

// The sniffer (25 Types and the allowlist). A file's type is decided from both its declared type and a sniff of
// its first FileSniffBytes bytes: a magic-number table for document, image, archive and executable formats (with
// zip disambiguation, zip.go), the WHATWG sniff of net/http for markup, and text-likeness (textlike.go). When the
// declared and the sniffed type disagree, the stricter wins: both must pass the allowlist, and the class is binary
// when either is. Text-likeness decides the content controls: a text-like file is screened as text whatever its
// class (a %PDF- prefix in front of text, a UTF-16 file).

// Sniffed is what the sniff decided about a file.
type Sniffed struct {
	Declared string         // the declared type, normalised; "" for none or application/octet-stream
	Sniffed  string         // the type the bytes show; "" when they show none
	Family   string         // the stricter of the two families (policy.FileFamily); "" when neither is known
	Safe     string         // the type the file is served as
	Class    core.FileClass // binary when either type is binary, or neither is known
	TextLike bool
	Encoding Encoding // how the text decodes, for a text-like file whose bytes decode ("" otherwise)
	// Disguised: the file is text-like but classed binary (a magic prefix in front of text, a binary type declared
	// over text). It is screened as text and delivered only as its original bytes: if screening would change
	// anything, the whole file is withheld.
	Disguised bool
}

// magic is one entry of the magic-number table.
type magic struct {
	off  int
	sig  []byte
	typ  string
	test func(head []byte) bool // optional further check
}

var magics = []magic{
	{sig: []byte("%PDF-"), typ: "application/pdf"},
	{sig: []byte("\x89PNG\r\n\x1a\n"), typ: "image/png"},
	{sig: []byte{0xFF, 0xD8, 0xFF}, typ: "image/jpeg"},
	{sig: []byte("GIF87a"), typ: "image/gif"},
	{sig: []byte("GIF89a"), typ: "image/gif"},
	{sig: []byte("RIFF"), typ: "image/webp", test: func(h []byte) bool { return len(h) >= 12 && string(h[8:12]) == "WEBP" }},
	{sig: []byte{0x1F, 0x8B}, typ: "application/gzip"},
	{sig: []byte{'7', 'z', 0xBC, 0xAF, 0x27, 0x1C}, typ: "application/x-7z-compressed"},
	{sig: []byte("Rar!\x1a\x07"), typ: "application/vnd.rar"},
	{sig: []byte("BZh"), typ: "application/x-bzip2"},
	{sig: []byte{0xFD, '7', 'z', 'X', 'Z', 0x00}, typ: "application/x-xz"},
	{sig: []byte{0x28, 0xB5, 0x2F, 0xFD}, typ: "application/zstd"},
	{off: 257, sig: []byte("ustar"), typ: "application/x-tar"},
	{sig: []byte("MZ"), typ: "application/vnd.microsoft.portable-executable"},
	{sig: []byte("\x7fELF"), typ: "application/x-executable"},
	{sig: []byte{0xFE, 0xED, 0xFA, 0xCE}, typ: "application/x-mach-binary"},
	{sig: []byte{0xFE, 0xED, 0xFA, 0xCF}, typ: "application/x-mach-binary"},
	{sig: []byte{0xCE, 0xFA, 0xED, 0xFE}, typ: "application/x-mach-binary"},
	{sig: []byte{0xCF, 0xFA, 0xED, 0xFE}, typ: "application/x-mach-binary"},
	{sig: []byte{0xCA, 0xFE, 0xBA, 0xBE}, typ: "application/x-mach-binary"}, // also Java classes: executable either way
	{sig: []byte("\x00asm"), typ: "application/wasm"},
	{sig: []byte("#!"), typ: "application/x-sh"},
	{sig: []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}, typ: "application/x-ole-storage"}, // legacy office
}

// sniffMagic returns the type a binary magic at the start of head names, "" for none.
func sniffMagic(head []byte) string {
	if isZip(head) {
		switch k := zipKind(head); k {
		case "ooxml":
			return ooxmlGeneric
		case "":
			return "application/zip"
		default:
			return k
		}
	}
	for _, m := range magics {
		if len(head) >= m.off+len(m.sig) && bytes.Equal(head[m.off:m.off+len(m.sig)], m.sig) &&
			(m.test == nil || m.test(head)) {
			return m.typ
		}
	}
	return ""
}

// sniffMarkup returns the active or markup type of a text head: HTML by the WHATWG sniff, SVG by its root element
// after an XML prolog and comments, other XML as application/xml; "" for plain text.
func sniffMarkup(text string) string {
	s := strings.TrimLeft(text, " \t\r\n\f\uFEFF")
	lower := strings.ToLower(s[:min(len(s), 1024)])
	for {
		switch {
		case strings.HasPrefix(lower, "<?xml"):
			i := strings.Index(lower, "?>")
			if i < 0 {
				return "application/xml"
			}
			lower = strings.TrimLeft(lower[i+2:], " \t\r\n\f")
			continue
		case strings.HasPrefix(lower, "<!--"):
			i := strings.Index(lower, "-->")
			if i < 0 {
				return ""
			}
			lower = strings.TrimLeft(lower[i+3:], " \t\r\n\f")
			continue
		case strings.HasPrefix(lower, "<!doctype svg"), strings.HasPrefix(lower, "<svg"):
			return "image/svg+xml"
		}
		break
	}
	if strings.HasPrefix(http.DetectContentType([]byte(s[:min(len(s), core.FileSniffBytes)])), "text/html") ||
		strings.HasPrefix(lower, "<!doctype html") || strings.HasPrefix(lower, "<html") {
		return "text/html"
	}
	if strings.HasPrefix(lower, "<") && strings.Contains(lower, "xmlns") {
		return "application/xml"
	}
	return ""
}

// familyRank orders families from least to most restrictive, for "the stricter wins".
func familyRank(f string) int {
	switch f {
	case "":
		return -1
	case policy.FamilyText:
		return 0
	case policy.FamilyImages:
		return 1
	case policy.FamilyDocuments:
		return 2
	case policy.FamilyOther:
		return 3
	case policy.FamilyArchives:
		return 4
	case policy.FamilyActive:
		return 5
	}
	return 6 // executables
}

// Sniff decides a file's types and class from its declared type and its head (at most FileSniffBytes bytes are
// read; a shorter head is the whole file). It never fails and never panics.
func Sniff(declared string, head []byte) Sniffed {
	if len(head) > core.FileSniffBytes {
		head = head[:core.FileSniffBytes]
	}
	truncated := len(head) == core.FileSniffBytes
	s := Sniffed{Declared: kit.NormalizeMediaType(declared)}
	if s.Declared == "application/octet-stream" {
		s.Declared = ""
	}
	famD := policy.FileFamily(s.Declared)
	s.Sniffed = sniffMagic(head)
	switch {
	case len(head) == 0:
		// No bytes yet (or an empty file): the declared type alone decides.
	case s.Sniffed != "":
		// Text after a magic prefix (%PDF- in front of text) is still text-like.
		if n := magicPrefix(head); n > 0 {
			s.Encoding = textEncoding(head[n:], truncated)
		}
	default:
		n := magicPrefix(head) // leading NULs
		if enc := textEncoding(head[n:], truncated); enc != "" {
			s.Encoding = enc
			if n == 0 {
				text, _ := decode(head[len(bomBytes(head)):], enc, truncated)
				s.Sniffed = sniffMarkup(text)
				if s.Sniffed == "" {
					s.Sniffed = "text/plain"
				}
			}
		}
	}
	famS := policy.FileFamily(s.Sniffed)
	if s.Sniffed == ooxmlGeneric {
		famS = policy.FamilyDocuments
	}
	s.Family = famD
	if familyRank(famS) > familyRank(famD) {
		s.Family = famS
	}
	classOf := func(f string) core.FileClass {
		if f == "" {
			return ""
		}
		return core.FileClass(policy.FileClassOf(f))
	}
	cd, cs := classOf(famD), classOf(famS)
	switch {
	case cd == "" && cs == "", cd == core.FileClassBinary, cs == core.FileClassBinary:
		s.Class = core.FileClassBinary
	default:
		s.Class = core.FileClassText
	}
	// A file without bytes that decode as text is binary, whatever it declares.
	if len(head) > 0 && s.Encoding == "" && cs != core.FileClassText {
		s.Class = core.FileClassBinary
	}
	s.TextLike = s.Encoding != "" || famD == policy.FamilyText || famD == policy.FamilyActive
	s.Disguised = s.TextLike && s.Class == core.FileClassBinary
	s.Safe = safeType(s, famD, famS)
	return s
}

// bomBytes returns the byte order mark at the start of b.
func bomBytes(b []byte) []byte {
	_, n := bom(b)
	return b[:n]
}

// safeType is the type a file is served as: application/octet-stream for active content, archives, executables
// and anything unknown; else the sniffed type where the bytes show one, the declared type otherwise. Text is served
// as text/plain unless it declares a text type.
func safeType(s Sniffed, famD, famS string) string {
	switch s.Family {
	case policy.FamilyText:
		if famD == policy.FamilyText && s.Class == core.FileClassText {
			return s.Declared
		}
		return "text/plain"
	case policy.FamilyImages:
		if famS == policy.FamilyImages {
			return s.Sniffed
		}
		if famS == "" && famD == policy.FamilyImages {
			return s.Declared
		}
	case policy.FamilyDocuments:
		switch {
		case famS == policy.FamilyDocuments && s.Sniffed != ooxmlGeneric:
			return s.Sniffed
		case famS == policy.FamilyDocuments && strings.HasPrefix(s.Declared, ooxmlGeneric+"."):
			return s.Declared
		case famS == "" && famD == policy.FamilyDocuments:
			return s.Declared
		}
	}
	return "application/octet-stream"
}

// Sniffer is the gateway's core.FileSniffer (Sniff).
type Sniffer struct{}

var _ core.FileSniffer = Sniffer{}

// Class implements core.FileSniffer: the safe type, the class and text-likeness. With no head (a decision from
// the declared type alone, before any byte) the class is the declared type's: binary when unknown.
func (Sniffer) Class(declared string, head []byte) (string, core.FileClass, bool) {
	s := Sniff(declared, head)
	return s.Safe, s.Class, s.TextLike
}
