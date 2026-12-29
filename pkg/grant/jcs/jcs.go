// Package jcs canonicalizes JSON per RFC 8785 (JSON Canonicalization Scheme) with a strict parser, for the hashes
// that bind an approval to an op input: the descriptor hash (06 Descriptor hash), body-pointer hashes (bh) and MCP
// argument hashes (ah).
//
// Two different inputs must never have the same canonical form unless every consumer reads them as the same value.
// The parser therefore rejects, instead of normalising, everything a consumer might read differently:
//
//   - invalid UTF-8 and escaped lone surrogates (encoding/json would turn both into U+FFFD);
//   - duplicate object member names;
//   - integer literals outside ±(2^53 − 1) that a float64 can't hold exactly, which a float64 reader rounds but an
//     integer reader does not, and integral values whose canonical digits wouldn't be exact either;
//   - numbers that overflow float64, and non-zero numbers that underflow to zero;
//   - nesting deeper than MaxDepth, inputs larger than MaxInput, and anything after the value.
package jcs

import (
	"bytes"
	"errors"
	"math"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Limits.
const (
	MaxInput = 1 << 20
	MaxDepth = 64
	// MaxSafeInteger is the largest magnitude below which every integer literal is exact as a float64 (2^53 − 1).
	MaxSafeInteger = 1<<53 - 1
)

// ReasonInexactInteger is the Reason of an integer a float64 can't hold exactly (beyond ±(2^53 − 1)): callers tell
// the sender to send such a value as a string.
const ReasonInexactInteger = "integer not exactly representable as a float64"

// Error is a parse error at a byte offset. It never quotes the input.
type Error struct {
	Offset int
	Reason string
}

func (e *Error) Error() string { return "jcs: " + e.Reason + " at offset " + strconv.Itoa(e.Offset) }

// ErrTooLarge is returned for inputs larger than MaxInput.
var ErrTooLarge = errors.New("jcs: input too large")

// Canonicalize parses one JSON value from b and returns its RFC 8785 canonical form.
func Canonicalize(b []byte) ([]byte, error) {
	if len(b) > MaxInput {
		return nil, ErrTooLarge
	}
	p := parser{in: b}
	p.ws()
	v, err := p.value(0)
	if err != nil {
		return nil, err
	}
	p.ws()
	if p.pos != len(p.in) {
		return nil, p.fail("trailing data")
	}
	var out bytes.Buffer
	out.Grow(len(b))
	write(&out, v)
	return out.Bytes(), nil
}

// Valid reports whether b is one strict JSON value as Canonicalize accepts it.
func Valid(b []byte) error {
	_, err := Canonicalize(b)
	return err
}

type kind uint8

const (
	kNull kind = iota
	kTrue
	kFalse
	kNumber
	kString
	kArray
	kObject
)

type member struct {
	key string
	val *node
}

type node struct {
	k    kind
	num  float64
	str  string
	arr  []*node
	memb []member
}

type parser struct {
	in  []byte
	pos int
}

func (p *parser) fail(reason string) error { return &Error{Offset: p.pos, Reason: reason} }

func (p *parser) ws() {
	for p.pos < len(p.in) {
		switch p.in[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *parser) lit(s string) bool {
	if bytes.HasPrefix(p.in[p.pos:], []byte(s)) {
		p.pos += len(s)
		return true
	}
	return false
}

func (p *parser) value(depth int) (*node, error) {
	if depth > MaxDepth {
		return nil, p.fail("nesting too deep")
	}
	if p.pos >= len(p.in) {
		return nil, p.fail("unexpected end of input")
	}
	switch c := p.in[p.pos]; {
	case c == '{':
		return p.object(depth)
	case c == '[':
		return p.array(depth)
	case c == '"':
		s, err := p.string()
		if err != nil {
			return nil, err
		}
		return &node{k: kString, str: s}, nil
	case c == 't':
		if p.lit("true") {
			return &node{k: kTrue}, nil
		}
	case c == 'f':
		if p.lit("false") {
			return &node{k: kFalse}, nil
		}
	case c == 'n':
		if p.lit("null") {
			return &node{k: kNull}, nil
		}
	case c == '-' || (c >= '0' && c <= '9'):
		return p.number()
	}
	return nil, p.fail("invalid value")
}

func (p *parser) object(depth int) (*node, error) {
	p.pos++ // {
	n := &node{k: kObject}
	seen := map[string]struct{}{}
	p.ws()
	if p.pos < len(p.in) && p.in[p.pos] == '}' {
		p.pos++
		return n, nil
	}
	for {
		p.ws()
		if p.pos >= len(p.in) || p.in[p.pos] != '"' {
			return nil, p.fail("expected member name")
		}
		at := p.pos
		key, err := p.string()
		if err != nil {
			return nil, err
		}
		if _, dup := seen[key]; dup {
			return nil, &Error{Offset: at, Reason: "duplicate member name"}
		}
		seen[key] = struct{}{}
		p.ws()
		if p.pos >= len(p.in) || p.in[p.pos] != ':' {
			return nil, p.fail("expected ':'")
		}
		p.pos++
		p.ws()
		v, err := p.value(depth + 1)
		if err != nil {
			return nil, err
		}
		n.memb = append(n.memb, member{key: key, val: v})
		p.ws()
		if p.pos >= len(p.in) {
			return nil, p.fail("unexpected end of input")
		}
		switch p.in[p.pos] {
		case ',':
			p.pos++
		case '}':
			p.pos++
			return n, nil
		default:
			return nil, p.fail("expected ',' or '}'")
		}
	}
}

func (p *parser) array(depth int) (*node, error) {
	p.pos++ // [
	n := &node{k: kArray}
	p.ws()
	if p.pos < len(p.in) && p.in[p.pos] == ']' {
		p.pos++
		return n, nil
	}
	for {
		p.ws()
		v, err := p.value(depth + 1)
		if err != nil {
			return nil, err
		}
		n.arr = append(n.arr, v)
		p.ws()
		if p.pos >= len(p.in) {
			return nil, p.fail("unexpected end of input")
		}
		switch p.in[p.pos] {
		case ',':
			p.pos++
		case ']':
			p.pos++
			return n, nil
		default:
			return nil, p.fail("expected ',' or ']'")
		}
	}
}

func hexVal(c byte) (rune, bool) {
	switch {
	case c >= '0' && c <= '9':
		return rune(c - '0'), true
	case c >= 'a' && c <= 'f':
		return rune(c-'a') + 10, true
	case c >= 'A' && c <= 'F':
		return rune(c-'A') + 10, true
	}
	return 0, false
}

func (p *parser) hex4() (rune, error) {
	if p.pos+4 > len(p.in) {
		return 0, p.fail("short \\u escape")
	}
	var r rune
	for i := range 4 {
		h, ok := hexVal(p.in[p.pos+i])
		if !ok {
			return 0, p.fail("invalid \\u escape")
		}
		r = r<<4 | h
	}
	p.pos += 4
	return r, nil
}

func (p *parser) string() (string, error) {
	p.pos++ // opening quote
	var sb strings.Builder
	for {
		if p.pos >= len(p.in) {
			return "", p.fail("unterminated string")
		}
		c := p.in[p.pos]
		switch {
		case c == '"':
			p.pos++
			return sb.String(), nil
		case c < 0x20:
			return "", p.fail("control character in string")
		case c == '\\':
			p.pos++
			if p.pos >= len(p.in) {
				return "", p.fail("unterminated escape")
			}
			e := p.in[p.pos]
			p.pos++
			switch e {
			case '"', '\\', '/':
				sb.WriteByte(e)
			case 'b':
				sb.WriteByte('\b')
			case 'f':
				sb.WriteByte('\f')
			case 'n':
				sb.WriteByte('\n')
			case 'r':
				sb.WriteByte('\r')
			case 't':
				sb.WriteByte('\t')
			case 'u':
				r, err := p.hex4()
				if err != nil {
					return "", err
				}
				if utf16.IsSurrogate(r) {
					if r >= 0xDC00 || !p.lit(`\u`) {
						return "", p.fail("lone surrogate")
					}
					r2, err := p.hex4()
					if err != nil {
						return "", err
					}
					if r2 < 0xDC00 || r2 > 0xDFFF {
						return "", p.fail("lone surrogate")
					}
					r = utf16.DecodeRune(r, r2)
				}
				sb.WriteRune(r)
			default:
				return "", p.fail("invalid escape")
			}
		case c < utf8.RuneSelf:
			sb.WriteByte(c)
			p.pos++
		default:
			r, size := utf8.DecodeRune(p.in[p.pos:])
			if r == utf8.RuneError && size <= 1 {
				return "", p.fail("invalid UTF-8")
			}
			sb.WriteRune(r)
			p.pos += size
		}
	}
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// mantissa returns the digits of a number literal before any exponent.
func mantissa(lit string) string {
	if i := strings.IndexAny(lit, "eE"); i >= 0 {
		return lit[:i]
	}
	return lit
}

// exactInteger reports whether the integer literal lit denotes exactly the float64 f, so that integer and float
// readers agree on its value. lit is short: ParseFloat already refused anything beyond float64 range.
func exactInteger(lit string, f float64) bool {
	n, ok := new(big.Int).SetString(lit, 10)
	if !ok {
		return false
	}
	g, acc := new(big.Float).SetFloat64(f).Int(nil)
	return acc == big.Exact && g.Cmp(n) == 0
}

func (p *parser) number() (*node, error) {
	start := p.pos
	if p.in[p.pos] == '-' {
		p.pos++
	}
	switch {
	case p.pos < len(p.in) && p.in[p.pos] == '0':
		p.pos++
	case p.pos < len(p.in) && p.in[p.pos] >= '1' && p.in[p.pos] <= '9':
		for p.pos < len(p.in) && isDigit(p.in[p.pos]) {
			p.pos++
		}
	default:
		return nil, p.fail("invalid number")
	}
	integer := true
	if p.pos < len(p.in) && p.in[p.pos] == '.' {
		integer = false
		p.pos++
		if p.pos >= len(p.in) || !isDigit(p.in[p.pos]) {
			return nil, p.fail("invalid number")
		}
		for p.pos < len(p.in) && isDigit(p.in[p.pos]) {
			p.pos++
		}
	}
	if p.pos < len(p.in) && (p.in[p.pos] == 'e' || p.in[p.pos] == 'E') {
		integer = false
		p.pos++
		if p.pos < len(p.in) && (p.in[p.pos] == '+' || p.in[p.pos] == '-') {
			p.pos++
		}
		if p.pos >= len(p.in) || !isDigit(p.in[p.pos]) {
			return nil, p.fail("invalid number")
		}
		for p.pos < len(p.in) && isDigit(p.in[p.pos]) {
			p.pos++
		}
	}
	lit := string(p.in[start:p.pos])
	f, err := strconv.ParseFloat(lit, 64)
	if err != nil {
		return nil, &Error{Offset: start, Reason: "number out of range"}
	}
	if f == 0 && strings.ContainsAny(mantissa(lit), "123456789") {
		return nil, &Error{Offset: start, Reason: "number underflows to zero"}
	}
	if a := math.Abs(f); a > MaxSafeInteger {
		// An integer literal must denote exactly the float64 it parses to, and so must the canonical form of an
		// integral value below 1e21 (written as plain digits), or canonicalising twice would differ.
		if integer && !exactInteger(lit, f) {
			return nil, &Error{Offset: start, Reason: ReasonInexactInteger}
		}
		if a < 1e21 && a == math.Trunc(a) && !exactInteger(FormatNumber(a), a) {
			return nil, &Error{Offset: start, Reason: ReasonInexactInteger}
		}
	}
	return &node{k: kNumber, num: f}, nil
}

func write(out *bytes.Buffer, n *node) {
	switch n.k {
	case kNull:
		out.WriteString("null")
	case kTrue:
		out.WriteString("true")
	case kFalse:
		out.WriteString("false")
	case kNumber:
		out.WriteString(FormatNumber(n.num))
	case kString:
		writeString(out, n.str)
	case kArray:
		out.WriteByte('[')
		for i, e := range n.arr {
			if i > 0 {
				out.WriteByte(',')
			}
			write(out, e)
		}
		out.WriteByte(']')
	case kObject:
		ms := slices.Clone(n.memb)
		slices.SortFunc(ms, func(a, b member) int { return compareUTF16(a.key, b.key) })
		out.WriteByte('{')
		for i, m := range ms {
			if i > 0 {
				out.WriteByte(',')
			}
			writeString(out, m.key)
			out.WriteByte(':')
			write(out, m.val)
		}
		out.WriteByte('}')
	}
}

// compareUTF16 orders strings by their UTF-16 code units, as RFC 8785 §3.2.3 requires.
func compareUTF16(a, b string) int {
	return slices.Compare(utf16.Encode([]rune(a)), utf16.Encode([]rune(b)))
}

func writeString(out *bytes.Buffer, s string) {
	const hexdigits = "0123456789abcdef"
	out.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"':
			out.WriteString(`\"`)
		case '\\':
			out.WriteString(`\\`)
		case '\b':
			out.WriteString(`\b`)
		case '\f':
			out.WriteString(`\f`)
		case '\n':
			out.WriteString(`\n`)
		case '\r':
			out.WriteString(`\r`)
		case '\t':
			out.WriteString(`\t`)
		default:
			if c < 0x20 {
				out.WriteString(`\u00`)
				out.WriteByte(hexdigits[c>>4])
				out.WriteByte(hexdigits[c&0xF])
			} else {
				out.WriteByte(c)
			}
		}
	}
	out.WriteByte('"')
}

// FormatNumber serializes a finite float64 as ECMAScript Number.prototype.toString does (RFC 8785 §3.2.2.3).
func FormatNumber(f float64) string {
	if f == 0 {
		return "0" // also -0
	}
	neg := f < 0
	if neg {
		f = -f
	}
	// Shortest round-trip digits and decimal exponent: d.ddddde±x.
	e := strconv.FormatFloat(f, 'e', -1, 64)
	mant, expPart, _ := strings.Cut(e, "e")
	digits := strings.Replace(mant, ".", "", 1)
	x, _ := strconv.Atoi(expPart)
	k := len(digits)
	n := x + 1 // position of the decimal point relative to the digits
	var s string
	switch {
	case k <= n && n <= 21:
		s = digits + strings.Repeat("0", n-k)
	case 0 < n && n <= 21:
		s = digits[:n] + "." + digits[n:]
	case -6 < n && n <= 0:
		s = "0." + strings.Repeat("0", -n) + digits
	default:
		sign := "+"
		if n-1 < 0 {
			sign = "-"
		}
		ex := n - 1
		if ex < 0 {
			ex = -ex
		}
		if k == 1 {
			s = digits + "e" + sign + strconv.Itoa(ex)
		} else {
			s = digits[:1] + "." + digits[1:] + "e" + sign + strconv.Itoa(ex)
		}
	}
	if neg {
		return "-" + s
	}
	return s
}
