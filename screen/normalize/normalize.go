// Package normalize builds the detection copy of a text (10 Normalisation): MIME parts decoded, HTML turned into
// text (comments, hidden elements, alt, title and link targets included so they are screened), NFKC, hidden
// characters stripped and counted, and look-alike letters folded inside mixed-script words. Every byte of the copy
// maps back to a byte range of the original, so a detector finding in the copy removes the right bytes of the text
// the agent would see.
//
// The package never fails and never panics on any input: what it can't decode stays as it is in the copy.
package normalize

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// Version is the normaliser version, part of the screening block's pipeline string.
const Version = 1

// MaxInput is the largest input Normalize processes; longer input is cut (Flags.Truncated) and the caller treats
// the rest as unscreened.
const MaxInput = 4 << 20

// Options selects how the input is decoded.
type Options struct {
	// ContentType is "text/plain", "text/html" or "message/rfc822". Empty sniffs: MIME when the text starts with a
	// header block that has MIME headers, HTML when it has HTML tags.
	ContentType string
}

// Flags counts what normalisation found. Hidden text is a deterministic signal for injection screening.
type Flags struct {
	HiddenChars  int  // zero-width, BiDi controls, tag characters, ANSI escapes and other controls stripped
	HTMLHidden   int  // HTML comments, hidden elements, script/style text, alt/title/href values extracted
	Autolinks    int  // links in angle brackets in HTML
	EncodedBlobs int  // long base64 or hex runs
	MixedScript  int  // words mixing Latin with look-alike scripts (folded for detection)
	MIMEParts    int  // MIME parts decoded
	BinaryParts  int  // MIME parts of binary content, of which the copy holds the printable characters
	Undecoded    int  // MIME parts nested too deep to decode or in an unknown encoding, left as they are
	Truncated    bool // input longer than MaxInput
}

// Text is a detection copy. S is what detectors read; Span maps byte ranges of S back to the original.
type Text struct {
	S     string
	Flags Flags
	lo    []int32
	hi    []int32
	n     int  // original length
	same  bool // S is what was read of the original, byte for byte; lo and hi are nil
}

// Span returns the byte range [start, end) of the original that covers the detection bytes [s, e). Out-of-range
// arguments are clamped; an empty range maps to an empty range.
func (t *Text) Span(s, e int) (int, int) {
	if s < 0 {
		s = 0
	}
	if t.same {
		switch e = min(e, len(t.S)); {
		case s < e:
			return s, e
		case s < len(t.S):
			return s, s
		}
		return t.n, t.n
	}
	if e > len(t.lo) {
		e = len(t.lo)
	}
	if s >= e {
		if s < len(t.lo) {
			return int(t.lo[s]), int(t.lo[s])
		}
		return t.n, t.n
	}
	lo, hi := int(t.lo[s]), int(t.hi[s])
	for i := s + 1; i < e; i++ {
		lo = min(lo, int(t.lo[i]))
		hi = max(hi, int(t.hi[i]))
	}
	return lo, hi
}

// mapped is a byte string whose bytes carry original ranges.
type mapped struct {
	b      []byte
	lo, hi []int32
}

func identity(s string) *mapped {
	m := &mapped{b: []byte(s), lo: make([]int32, len(s)), hi: make([]int32, len(s))}
	for i := 0; i < len(s); i++ {
		m.lo[i], m.hi[i] = int32(i), int32(i+1)
	}
	return m
}

// emit appends out, every byte mapped to the original range of src bytes [a, b) (b > a), or to [at, at) when the
// source range is empty.
func (m *mapped) emit(out []byte, src *mapped, a, b int) {
	if len(out) == 0 {
		return
	}
	var lo, hi int32
	switch {
	case a < b && b <= len(src.lo):
		lo, hi = src.lo[a], src.hi[a]
		for i := a + 1; i < b; i++ {
			lo, hi = min(lo, src.lo[i]), max(hi, src.hi[i])
		}
	case a < len(src.lo):
		lo, hi = src.lo[a], src.lo[a]
	case len(src.hi) > 0:
		lo, hi = src.hi[len(src.hi)-1], src.hi[len(src.hi)-1]
	}
	m.b = append(m.b, out...)
	for range out {
		m.lo = append(m.lo, lo)
		m.hi = append(m.hi, hi)
	}
}

// copyRange appends src bytes [a, b) with their own mapping.
func (m *mapped) copyRange(src *mapped, a, b int) {
	m.b = append(m.b, src.b[a:b]...)
	m.lo = append(m.lo, src.lo[a:b]...)
	m.hi = append(m.hi, src.hi[a:b]...)
}

func (m *mapped) text(n int, f Flags) *Text {
	return &Text{S: string(m.b), Flags: f, lo: m.lo, hi: m.hi, n: n}
}

// Normalize returns the detection copy of src.
func Normalize(src string, o Options) *Text { return normalize(src, o, true) }

// Readings returns what Normalize gives for a sniffed src and, when its HTML has links in angle brackets, the text
// without them. A reader of the source sees the link; an HTML reader skips it as a tag it doesn't know, and what stands
// on its two sides reads in one piece.
func Readings(src string) []*Text {
	out := []*Text{Normalize(src, Options{})}
	if out[0].Flags.Autolinks > 0 {
		out = append(out, normalize(src, Options{}, false))
	}
	return out
}

func normalize(src string, o Options, links bool) *Text {
	var f Flags
	text := cut(src, &f)
	ct := strings.ToLower(o.ContentType)
	if ct == "message/rfc822" || (ct == "" && LooksLikeMIME(src)) {
		return finish(decodeMIME(identity(text), &f, &mapped{}, links, 0), f, len(src))
	}
	if ct == "text/html" || (ct == "" && LooksLikeHTML(src)) {
		return finish(htmlToText(identity(text), &f, links), f, len(src))
	}
	if plain(text) {
		f.EncodedBlobs += countBlobs(text)
		return &Text{S: text, Flags: f, n: len(src), same: true}
	}
	return finish(identity(text), f, len(src))
}

// plain reports whether every stage of finish leaves text as it is: printable ASCII, tabs and line ends.
func plain(text string) bool {
	for i := 0; i < len(text); i++ {
		if !plainByte[text[i]] {
			return false
		}
	}
	return true
}

// plainByte are the ASCII characters no stage changes.
var plainByte = func() (t [256]bool) {
	for c := range utf8.RuneSelf {
		t[c] = !hidden(rune(c))
	}
	return t
}()

// plainRun returns the end of the run of plain characters of b that starts at i.
func plainRun(b []byte, i int) int {
	for i < len(b) && plainByte[b[i]] {
		i++
	}
	return i
}

// cut returns what of src is read.
func cut(src string, f *Flags) string {
	if len(src) > MaxInput {
		f.Truncated = true
		return src[:MaxInput]
	}
	return src
}

// finish runs the stages after decoding on m, a reading of a text of n bytes.
func finish(m *mapped, f Flags, n int) *Text {
	m = stripStage(m, &f)
	m = nfkcStage(m)
	m = stripStage(m, &f) // NFKC can't produce hidden characters today; stay safe if tables change
	m = foldMixed(m, &f)
	m = foldDigits(m)
	m = foldDashes(m)
	f.EncodedBlobs += countBlobs(m.b)
	return m.text(n, f)
}

// Part is what of a text a Copy reads.
type Part int

const (
	// Whole is the text itself, as it is or decoded.
	Whole Part = iota
	// Markup is an HTML document as it is, tags and attributes included. Names and numbers of the markup stand next to
	// each other in it, so only detectors that recognise a value by its own shape read it.
	Markup
	// Tags is what the tags of an HTML document say, without its text: a sentence can stand in a tag's name or
	// attributes, where a reader of the page doesn't see it and a reader of the source does.
	Tags
)

// Copy is one reading of a text (Copies).
type Copy struct {
	*Text
	Part Part
}

// Copies returns the detection copies of src: its Readings; where they were decoded from a message, the text as it is,
// read the same way; and for HTML, the document or the HTML parts of a message, the markup and its tags. Text that only
// looks like MIME or HTML, or whose headers lie about its body, reads differently decoded; a reader sees it as it is, so
// detectors run on both.
func Copies(src string) []Copy {
	var out []Copy
	for _, t := range Readings(src) {
		out = append(out, Copy{Text: t})
	}
	var f Flags
	n := len(src)
	text := cut(src, &f)
	html := LooksLikeHTML(src)
	var docs []*mapped
	if LooksLikeMIME(src) {
		df, parts := f, &mapped{}
		decodeMIME(identity(text), &df, parts, true, 0)
		if len(parts.b) > 0 {
			docs = append(docs, parts)
		}
		ct := "text/plain"
		if html {
			ct = "text/html"
		}
		plain := Normalize(src, Options{ContentType: ct})
		out = append(out, Copy{Text: plain})
		if plain.Flags.Autolinks > 0 {
			out = append(out, Copy{Text: normalize(src, Options{ContentType: ct}, false)})
		}
	}
	if html {
		docs = append(docs, identity(text))
	}
	for _, d := range docs {
		out = append(out, Copy{Text: finish(d, f, n), Part: Markup})
		if t := tagText(d); len(t.b) > 0 {
			out = append(out, Copy{Text: finish(t, f, n), Part: Tags})
		}
	}
	return out
}

// hidden reports runes stripped from the detection copy: format characters that render as nothing or reorder
// text, tag characters and controls other than tab and newlines.
func hidden(r rune) bool {
	switch {
	case r == '\t' || r == '\n' || r == '\r':
		return false
	case r >= 0xE0000 && r <= 0xE007F: // tag characters
		return true
	case r >= 0xFE00 && r <= 0xFE0F, r >= 0xE0100 && r <= 0xE01EF: // variation selectors
		return true
	case r == 0x034F || r == 0x115F || r == 0x1160 || r == 0x3164 || r == 0xFFA0 || r == 0x180E: // fillers
		return true
	case r == utf8.RuneError:
		return false
	}
	return unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Cc, r)
}

// Hidden reports whether r is a character the detection copy strips (zero-width, BiDi, tags, controls).
func Hidden(r rune) bool { return hidden(r) }

// stripStage removes ANSI CSI escapes and hidden characters, counting them.
func stripStage(src *mapped, f *Flags) *mapped {
	out := &mapped{b: make([]byte, 0, len(src.b)), lo: make([]int32, 0, len(src.b)), hi: make([]int32, 0, len(src.b))}
	for i := 0; i < len(src.b); {
		if j := plainRun(src.b, i); j > i {
			out.copyRange(src, i, j)
			i = j
			continue
		}
		if src.b[i] == 0x1b {
			f.HiddenChars++
			i = ansiEnd(src.b, i)
			continue
		}
		r, size := utf8.DecodeRune(src.b[i:])
		if hidden(r) {
			f.HiddenChars++
		} else {
			out.copyRange(src, i, i+size)
		}
		i += size
	}
	return out
}

// nfkcStage applies NFKC per normalisation segment. One input segment may come out in several pieces before the
// iterator advances; the pieces are collected and all map to the input segment they came from.
func nfkcStage(src *mapped) *mapped {
	out := &mapped{b: make([]byte, 0, len(src.b)), lo: make([]int32, 0, len(src.b)), hi: make([]int32, 0, len(src.b))}
	var n nfkc
	for i := 0; i < len(src.b); {
		// NFKC leaves ASCII as it is, but for the last character before another one, which that one may combine with.
		j := i
		for j < len(src.b) && src.b[j] < utf8.RuneSelf {
			j++
		}
		if j < len(src.b) && j > i {
			j--
		}
		out.copyRange(src, i, j)
		// What follows, up to the next ASCII character, which combines with nothing before it.
		for i = min(j+1, len(src.b)); i < len(src.b) && src.b[i] >= utf8.RuneSelf; {
			i++
		}
		if j < i {
			n.piece(out, src, j, i)
		}
	}
	return out
}

// nfkc is what the pieces of one text share: text that isn't English has one for nearly every word, and a new iterator
// for each would cost more than normalising the word.
type nfkc struct {
	it      norm.Iter
	pending []byte
}

// piece appends src bytes [from, to) in NFKC.
func (n *nfkc) piece(out, src *mapped, from, to int) {
	it, pending := &n.it, n.pending[:0]
	it.Init(norm.NFKC, src.b[from:to])
	start := from
	for !it.Done() {
		pending = append(pending, it.Next()...)
		b := from + it.Pos()
		if b <= start {
			if len(pending) > 4*(to-from)+64 { // defensive: the iterator always advances eventually
				break
			}
			continue
		}
		if string(pending) == string(src.b[start:b]) {
			out.copyRange(src, start, b)
		} else {
			out.emit(pending, src, start, b)
		}
		pending, start = pending[:0], b
	}
	n.pending = pending
}

// foldDigits folds decimal digits of other scripts (Arabic-Indic "٤٨٢٩١٣", Devanagari "४८२९१३", …) to ASCII, so a
// code written in them is screened as one; NFKC leaves them as they are.
func foldDigits(src *mapped) *mapped {
	if !hasOtherDigits(src.b) {
		return src
	}
	out := &mapped{b: make([]byte, 0, len(src.b)), lo: make([]int32, 0, len(src.b)), hi: make([]int32, 0, len(src.b))}
	for i := 0; i < len(src.b); {
		if j := plainRun(src.b, i); j > i {
			out.copyRange(src, i, j)
			i = j
			continue
		}
		r, size := utf8.DecodeRune(src.b[i:])
		if d, ok := digitValue(r); ok && r > unicode.MaxASCII {
			out.emit([]byte{d}, src, i, i+size)
		} else {
			out.copyRange(src, i, i+size)
		}
		i += size
	}
	return out
}

// foldDashes writes a Unicode hyphen, en dash or minus sign (U+2010–U+2013, U+2212; NFKC leaves them as they are)
// as '-' when it stands between two ASCII digits or upper-case letters: an HTML sign-in mail keeps a code on one line
// with a non-breaking hyphen ("482&#8209;913"), and the detectors split codes, phones and cards on '-' only. Between
// other characters a dash stays: "code–482913" is a keyword and a code, not a hyphenated id.
func foldDashes(src *mapped) *mapped {
	if !hasDash(src.b) {
		return src
	}
	groupByte := func(c byte) bool { return c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' }
	out := &mapped{b: make([]byte, 0, len(src.b)), lo: make([]int32, 0, len(src.b)), hi: make([]int32, 0, len(src.b))}
	for i := 0; i < len(src.b); {
		if j := plainRun(src.b, i); j > i {
			out.copyRange(src, i, j)
			i = j
			continue
		}
		r, size := utf8.DecodeRune(src.b[i:])
		if isDash(r) && i > 0 && groupByte(src.b[i-1]) && i+size < len(src.b) && groupByte(src.b[i+size]) {
			out.emit([]byte{'-'}, src, i, i+size)
		} else {
			out.copyRange(src, i, i+size)
		}
		i += size
	}
	return out
}

func isDash(r rune) bool { return r >= 0x2010 && r <= 0x2013 || r == 0x2212 }

func hasDash(b []byte) bool {
	for i := 0; i < len(b); {
		if b[i] < utf8.RuneSelf {
			i++
			continue
		}
		r, size := utf8.DecodeRune(b[i:])
		if isDash(r) {
			return true
		}
		i += size
	}
	return false
}

func hasOtherDigits(b []byte) bool {
	for i := 0; i < len(b); {
		if b[i] < utf8.RuneSelf {
			i++
			continue
		}
		r, size := utf8.DecodeRune(b[i:])
		if _, ok := digitValue(r); ok {
			return true
		}
		i += size
	}
	return false
}

// digitValue returns the value of a decimal digit (Unicode Nd) as an ASCII digit. Every Nd range runs from a zero
// in sets of ten.
func digitValue(r rune) (byte, bool) {
	if r < '0' || r > '9' && r < 0x0660 || !unicode.Is(unicode.Nd, r) { // U+0660 is the first one that isn't ASCII
		return 0, false
	}
	n := int64(r)
	for _, rg := range unicode.Nd.R16 {
		if lo := int64(rg.Lo); n >= lo && n <= int64(rg.Hi) {
			return "0123456789"[(n-lo)%10], true
		}
	}
	for _, rg := range unicode.Nd.R32 {
		if lo := int64(rg.Lo); n >= lo && n <= int64(rg.Hi) {
			return "0123456789"[(n-lo)%10], true
		}
	}
	return 0, false
}

// ansiEnd returns the end of the escape sequence starting with ESC at i. A CSI sequence (ECMA-48: ESC '[', parameter
// bytes 0x30–0x3F, intermediate bytes 0x20–0x2F, a final byte 0x40–0x7E) is stripped whole. Anything else, a
// malformed or unterminated CSI included, strips the ESC alone: the bytes after it are text and must stay visible
// to the rules (a stray "ESC [" before a newline would otherwise swallow the first letter of the next line).
func ansiEnd(b []byte, i int) int {
	if i+1 >= len(b) || b[i+1] != '[' {
		return i + 1
	}
	j := i + 2
	for j < len(b) && j < i+64 && b[j] >= 0x30 && b[j] <= 0x3f {
		j++
	}
	for j < len(b) && j < i+64 && b[j] >= 0x20 && b[j] <= 0x2f {
		j++
	}
	if j < len(b) && j < i+64 && b[j] >= 0x40 && b[j] <= 0x7e {
		return j + 1
	}
	return i + 1
}

// countBlobs counts runs of at least 64 base64 or hex characters.
func countBlobs[T string | []byte](b T) int {
	n, run := 0, 0
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '=' {
			run++
			continue
		}
		if run >= 64 {
			n++
		}
		run = 0
	}
	if run >= 64 {
		n++
	}
	return n
}
