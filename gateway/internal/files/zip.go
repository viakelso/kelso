package files

import (
	"bytes"
	"encoding/binary"
	"strings"
)

// Zip disambiguation (25 Types and the allowlist). OOXML and ODF files are zip archives; a sniff calls a zip a
// document only when its first local file entry says so:
//
//   - OOXML: the first entry is named [Content_Types].xml;
//   - ODF: the first entry is named mimetype, is stored (compression method 0), and its content is an
//     application/vnd.oasis.opendocument.* type.
//
// Any other zip is an archive, whatever its name or declared type. Only the head (FileSniffBytes) is read; an
// entry that doesn't fit in it is an archive. The parser reads fixed offsets with bounds checks and never panics.

const (
	zipLocalHeader = 30 // fixed part of a local file header
	zipMaxName     = 256
	ooxmlFirst     = "[Content_Types].xml"
	odfFirst       = "mimetype"
	odfPrefix      = "application/vnd.oasis.opendocument."
	// ooxmlGeneric is served for an OOXML package whose declared type names no OOXML kind.
	ooxmlGeneric = "application/vnd.openxmlformats-officedocument"
)

var zipMagic = []byte("PK\x03\x04")

// isZip reports whether head starts a zip archive (a local file header, or the end record of an empty archive).
func isZip(head []byte) bool {
	return bytes.HasPrefix(head, zipMagic) || bytes.HasPrefix(head, []byte("PK\x05\x06"))
}

// zipKind classifies a zip head: "ooxml", the ODF media type, or "" for an archive.
func zipKind(head []byte) string {
	if !bytes.HasPrefix(head, zipMagic) || len(head) < zipLocalHeader {
		return ""
	}
	flags := binary.LittleEndian.Uint16(head[6:8])
	method := binary.LittleEndian.Uint16(head[8:10])
	csize := binary.LittleEndian.Uint32(head[18:22])
	nameLen := int(binary.LittleEndian.Uint16(head[26:28]))
	extraLen := int(binary.LittleEndian.Uint16(head[28:30]))
	if nameLen == 0 || nameLen > zipMaxName || zipLocalHeader+nameLen > len(head) {
		return ""
	}
	name := string(head[zipLocalHeader : zipLocalHeader+nameLen])
	switch name {
	case ooxmlFirst:
		return "ooxml"
	case odfFirst:
		if method != 0 {
			return ""
		}
		start := zipLocalHeader + nameLen + extraLen
		if start > len(head) {
			return ""
		}
		end := start + int(csize)
		if csize == 0 && flags&0x8 != 0 {
			// Sizes follow the data (a streaming writer): the entry ends at the next signature.
			i := bytes.Index(head[start:min(len(head), start+129)], []byte("PK"))
			if i < 0 {
				return ""
			}
			end = start + i
		}
		if end <= start || end-start > 128 || end > len(head) {
			return ""
		}
		mt := string(head[start:end])
		if strings.HasPrefix(mt, odfPrefix) && mediaTypeOK(mt) {
			return mt
		}
	}
	return ""
}

// mediaTypeOK reports whether t is a lower-case type/subtype of restricted-name characters.
func mediaTypeOK(t string) bool {
	typ, sub, ok := strings.Cut(t, "/")
	if !ok || typ == "" || sub == "" || len(t) > 255 {
		return false
	}
	for i := 0; i < len(t); i++ {
		c := t[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && !strings.ContainsRune("!#$&-^_.+/", rune(c)) {
			return false
		}
	}
	return true
}
