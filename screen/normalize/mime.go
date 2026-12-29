package normalize

import (
	"bytes"
	"mime"
	"slices"
	"strings"
	"unicode/utf8"
)

// maxMIMEDepth is how deep nested parts and messages are decoded: the parser recurses, and the sender controls the
// nesting. What lies deeper stays encoded and is counted (Flags.Undecoded).
const maxMIMEDepth = 8

// LooksLikeMIME reports whether s starts with an RFC 5322 header block that carries MIME headers.
func LooksLikeMIME(s string) bool {
	hdr, _, ok := headerBlock([]byte(s))
	if !ok || len(hdr) == 0 {
		return false
	}
	for _, h := range hdr {
		switch strings.ToLower(h.name) {
		case "mime-version", "content-type", "content-transfer-encoding":
			return true
		}
	}
	return false
}

// DecodeMIME returns the detection copy of a MIME message: header values (RFC 2047 words decoded) and every part
// decoded from base64 or quoted-printable, HTML parts turned into text, with the text around the boundaries. A part
// that isn't text whatever its type says gives its printable characters (Flags.BinaryParts); one in an encoding this
// package doesn't know stays as it is (Flags.Undecoded). Each decoded byte maps to the encoded bytes it came from. It
// never panics and accepts any input.
func DecodeMIME(src string) *Text {
	var f Flags
	n := len(src)
	if len(src) > MaxInput {
		src, f.Truncated = src[:MaxInput], true
	}
	return decodeMIME(identity(src), &f, &mapped{}, true, 0).text(n, f)
}

type header struct {
	name, value string
	a, b        int // range of the whole field in the block's input, folding included
}

// MIMEHeaders returns the header fields at the start of a MIME message, values unfolded and RFC 2047 words decoded,
// as name and value pairs; nil when s doesn't start with a header block that has MIME headers. The item classifier
// reads a raw message's sender, subject and automation headers with it.
func MIMEHeaders(s string) [][2]string {
	if !LooksLikeMIME(s) {
		return nil
	}
	hs, _, _ := headerBlock([]byte(s))
	out := make([][2]string, 0, len(hs))
	for _, h := range hs {
		v := h.value
		if d, err := wordDecoder.DecodeHeader(v); err == nil {
			v = d
		}
		out = append(out, [2]string{h.name, v})
	}
	return out
}

// headerBlock parses the header fields at the start of b. ok is false when b doesn't start with a header field.
// body is the offset after the blank line (or len(b) when there is none).
func headerBlock(b []byte) (hs []header, body int, ok bool) {
	var value []byte // of the last field, whose folded lines are still to come
	flush := func() {
		if len(hs) > 0 {
			hs[len(hs)-1].value = string(value)
		}
	}
	defer flush()
	i := 0
	for i < len(b) {
		end := bytes.IndexByte(b[i:], '\n')
		var line []byte
		next := len(b)
		if end >= 0 {
			line, next = b[i:i+end], i+end+1
		} else {
			line = b[i:]
		}
		line = bytes.TrimSuffix(line, []byte("\r"))
		if len(line) == 0 {
			return hs, next, len(hs) > 0
		}
		if (line[0] == ' ' || line[0] == '\t') && len(hs) > 0 {
			value = append(append(value, ' '), bytes.TrimSpace(line)...)
			hs[len(hs)-1].b = next
			i = next
			continue
		}
		colon := bytes.IndexByte(line, ':')
		if colon <= 0 || !isFieldName(line[:colon]) {
			return hs, i, false
		}
		flush()
		hs = append(hs, header{name: string(line[:colon]), a: i, b: next})
		value = append(value[:0], bytes.TrimSpace(line[colon+1:])...)
		i = next
	}
	return hs, len(b), len(hs) > 0
}

func isFieldName(b []byte) bool {
	for _, c := range b {
		if c <= ' ' || c > '~' || c == ':' {
			return false
		}
	}
	return true
}

func view(m *mapped, a, b int) *mapped { return &mapped{b: m.b[a:b], lo: m.lo[a:b], hi: m.hi[a:b]} }

var wordDecoder = &mime.WordDecoder{CharsetReader: nil}

// decodeMIME decodes the message src. The decoded markup of its HTML parts is added to html; links is htmlToText's.
func decodeMIME(src *mapped, f *Flags, html *mapped, links bool, depth int) *mapped {
	hs, body, ok := headerBlock(src.b)
	if !ok {
		return src
	}
	if depth > maxMIMEDepth {
		f.Undecoded++
		return src
	}
	out := &mapped{}
	var ctype string
	var ctes []string
	for _, h := range hs {
		switch strings.ToLower(h.name) {
		case "content-type":
			ctype = h.value
		case "content-transfer-encoding":
			ctes = append(ctes, h.value)
		}
		if strings.Contains(h.value, "=?") {
			if dec, err := wordDecoder.DecodeHeader(h.value); err == nil {
				out.emit([]byte(h.name+": "+dec+"\n"), src, h.a, h.b)
				continue
			}
		}
		out.copyRange(src, h.a, h.b)
	}
	f.MIMEParts++
	mt, params, err := mime.ParseMediaType(ctype)
	if err != nil || ctype == "" {
		mt = "text/plain"
	}
	bodyView := view(src, body, len(src.b))
	cte := encodingOf(ctes)
	switch {
	case strings.HasPrefix(mt, "multipart/") && params["boundary"] != "":
		// RFC 2045 6.4 allows no encoding of a multipart. Mailers that name one anyway send the parts as they are, so
		// it counts only when no boundary shows without it.
		segs := splitParts(bodyView.b, params["boundary"])
		if !slices.ContainsFunc(segs, func(s segment) bool { return s.part }) {
			bodyView = decodeCTE(bodyView, cte, f)
			segs = splitParts(bodyView.b, params["boundary"])
		}
		for _, seg := range segs {
			p := view(bodyView, seg.a, seg.b)
			if seg.part {
				p = decodeMIMEPart(p, f, html, links, depth+1)
			}
			out.emit([]byte("\n"), bodyView, seg.a, min(seg.a+1, seg.b))
			out.copyRange(p, 0, len(p.b))
		}
		return out
	case mt == "message/rfc822":
		p := decodeMIME(decodeCTE(bodyView, cte, f), f, html, links, depth+1)
		out.copyRange(p, 0, len(p.b))
		return out
	}
	dec := decodeCTE(bodyView, cte, f)
	switch {
	case mt == "text/html":
		html.copyRange(dec, 0, len(dec.b))
		html.emit([]byte("\n"), dec, len(dec.b), len(dec.b))
		dec = htmlToText(dec, f, links)
	case strings.HasPrefix(mt, "text/") || mt == "":
	case !utf8.Valid(dec.b) || bytes.IndexByte(dec.b, 0) >= 0:
		f.BinaryParts++
		dec = printable(dec)
	}
	out.copyRange(dec, 0, len(dec.b))
	return out
}

// decodeMIMEPart decodes one body part: its own header block, then its content. A part without headers is text.
func decodeMIMEPart(m *mapped, f *Flags, html *mapped, links bool, depth int) *mapped {
	if _, _, ok := headerBlock(m.b); !ok {
		return m
	}
	return decodeMIME(m, f, html, links, depth)
}

// encodingOf is the encoding that Content-Transfer-Encoding headers name, in lower case, without comments (RFC 2045
// 6.1, RFC 822 3.4.3), quotes and parameters; "" when the content is as it is. Among several headers the ones that
// change nothing don't count, and two that differ name an encoding no one knows.
func encodingOf(values []string) string {
	enc := ""
	for _, v := range values {
		var b strings.Builder
		comment := 0
		for i := 0; i < len(v); i++ {
			switch c := v[i]; {
			case c == '\\' && comment > 0:
				i++
			case c == '(':
				comment++
			case c == ')' && comment > 0:
				comment--
			case comment == 0:
				b.WriteByte(c)
			}
		}
		name, _, _ := strings.Cut(b.String(), ";")
		switch name = strings.ToLower(strings.Trim(name, "\"' \t")); name {
		case "", "7bit", "8bit", "binary", enc:
		default:
			if enc != "" {
				return enc + " " + name
			}
			enc = name
		}
	}
	return enc
}

// decodeCTE decodes content in the encoding encodingOf gave.
func decodeCTE(m *mapped, cte string, f *Flags) *mapped {
	switch cte {
	case "":
	case "base64":
		return decodeBase64(m)
	case "quoted-printable":
		return decodeQP(m)
	default:
		f.Undecoded++
	}
	return m
}

// printable is the printable ASCII text of a binary body: a run of other bytes ends a line, and NUL is dropped, so
// UTF-16 text reads as its characters.
func printable(m *mapped) *mapped {
	out := &mapped{}
	for i, c := range m.b {
		switch {
		case c == 0:
		case c == '\t' || c >= ' ' && c <= '~':
			out.copyRange(m, i, i+1)
		case len(out.b) > 0 && out.b[len(out.b)-1] != '\n':
			out.emit([]byte("\n"), m, i, i+1)
		}
	}
	return out
}

// segment is a range [a, b) of a multipart body: a part, or the text before the first boundary or after the last.
type segment struct {
	a, b int
	part bool
}

// splitParts returns the segments of a multipart body: everything but the boundary lines. A boundary after the
// closing one starts a part again, as lenient readers take it.
func splitParts(b []byte, boundary string) []segment {
	delim := []byte("--" + boundary)
	var out []segment
	cur := segment{}
	add := func(end int) {
		if cur.b = end; cur.a < cur.b {
			out = append(out, cur)
		}
	}
	for i := 0; i < len(b); {
		end := bytes.IndexByte(b[i:], '\n')
		next := len(b)
		if end >= 0 {
			next = i + end + 1
		}
		line := bytes.TrimRight(b[i:next], "\r\n \t")
		if bytes.HasPrefix(line, delim) {
			add(i)
			cur = segment{a: next, part: !bytes.Equal(line[len(delim):], []byte("--"))}
		}
		i = next
	}
	add(len(b))
	return out
}

func b64val(c byte) (byte, bool) {
	switch {
	case c >= 'A' && c <= 'Z':
		return c - 'A', true
	case c >= 'a' && c <= 'z':
		return c - 'a' + 26, true
	case c >= '0' && c <= '9':
		return c - '0' + 52, true
	case c == '+' || c == '-':
		return 62, true
	case c == '/' || c == '_':
		return 63, true
	}
	return 0, false
}

// decodeBase64 decodes standard or URL-safe base64, skipping whitespace; each decoded byte maps to its 4-character
// quantum. Decoding stops at padding or at the first invalid character; the rest is kept as it is.
func decodeBase64(m *mapped) *mapped {
	out := &mapped{}
	var q [4]byte
	var qpos [4]int
	n := 0
	i := 0
	flush := func() {
		if n < 2 {
			return
		}
		bs := []byte{q[0]<<2 | q[1]>>4, q[1]<<4 | q[2]>>2, q[2]<<6 | q[3]}
		out.emit(bs[:n-1], m, qpos[0], qpos[n-1]+1)
	}
	for ; i < len(m.b); i++ {
		c := m.b[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			continue
		}
		v, ok := b64val(c)
		if !ok {
			break
		}
		q[n], qpos[n] = v, i
		n++
		if n == 4 {
			flush()
			n, q = 0, [4]byte{}
		}
	}
	flush()
	for i < len(m.b) && m.b[i] == '=' {
		i++
	}
	if i < len(m.b) {
		out.copyRange(m, i, len(m.b))
	}
	return out
}

func hexval(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	}
	return 0, false
}

// decodeQP decodes quoted-printable: "=XX" maps to its three bytes, soft line breaks vanish, a stray "=" stays.
func decodeQP(m *mapped) *mapped {
	out := &mapped{}
	b := m.b
	for i := 0; i < len(b); {
		if b[i] != '=' {
			out.copyRange(m, i, i+1)
			i++
			continue
		}
		if i+1 < len(b) && b[i+1] == '\n' {
			i += 2
			continue
		}
		if i+2 < len(b) && b[i+1] == '\r' && b[i+2] == '\n' {
			i += 3
			continue
		}
		if i+2 < len(b) {
			h, ok1 := hexval(b[i+1])
			l, ok2 := hexval(b[i+2])
			if ok1 && ok2 {
				out.emit([]byte{h<<4 | l}, m, i, i+3)
				i += 3
				continue
			}
		}
		out.copyRange(m, i, i+1)
		i++
	}
	return out
}
