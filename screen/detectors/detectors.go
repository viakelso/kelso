// Package detectors holds the deterministic detectors of the content filter (10 Detectors, v1): secrets by
// provider pattern, keyword context and entropy; one-time codes near keywords in several languages; auth links;
// email, phone, card, IBAN, IP addresses and tokens in URLs; and admin-defined RE2 patterns.
//
// Detectors run on the normalised detection copy and return byte spans of it. They never return matched values:
// a Span names a kind, a label and a score. Detectors never verify a secret against its provider; that would leak
// it.
package detectors

import (
	"context"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"

	"viakelso.com/kelso/screen"
)

// Version is the detector set version, part of the screening block's pipeline string and of cache keys.
const Version = 1

// Span is one detector hit in the detection copy, as a byte range [Start, End).
type Span struct {
	Start, End int
	Kind       string  // screen.Kind*, or "custom" for admin patterns
	Label      string  // finer label shown in "full" markers: "github-token", "private-key"; may be empty
	Score      float32 // 0..1
	Detector   string  // detector id, e.g. "secret.github-pat", "otp.keywords"
}

// Builtin lists the kinds with a built-in detector.
var Builtin = []string{screen.KindSecret, screen.KindOTP, screen.KindAuthLink, screen.KindEmail, screen.KindPhone,
	screen.KindCard, screen.KindIBAN, screen.KindIP, screen.KindURLToken, screen.KindKelsoToken}

// Supported reports whether kind has a built-in detector in this version. Person, address, org and national ids
// need NER or per-country plugins (later).
func Supported(kind string) bool { return slices.Contains(Builtin, kind) }

// Custom is an admin-defined detector: an RE2 pattern with a name. Its spans have Kind "custom" and Label Name.
type Custom struct {
	Name string
	re   *regexp.Regexp
}

// MaxCustomPattern bounds an admin pattern's length.
const MaxCustomPattern = 1024

// NewCustom compiles an admin pattern. RE2 guarantees linear-time matching.
func NewCustom(name, expr string) (Custom, error) {
	if name == "" {
		return Custom{}, fmt.Errorf("detectors: custom pattern needs a name")
	}
	if len(expr) == 0 || len(expr) > MaxCustomPattern {
		return Custom{}, fmt.Errorf("detectors: custom pattern %q: length must be 1..%d", name, MaxCustomPattern)
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		return Custom{}, fmt.Errorf("detectors: custom pattern %q: %w", name, err)
	}
	return Custom{Name: name, re: re}, nil
}

// Find returns the spans of the pattern in text (empty matches are skipped).
func (c Custom) Find(text string) []Span {
	if c.re == nil {
		return nil
	}
	var out []Span
	for _, m := range c.re.FindAllStringIndex(text, -1) {
		if m[1] > m[0] {
			out = append(out, Span{Start: m[0], End: m[1], Kind: "custom", Label: c.Name, Score: 1, Detector: "regex." + c.Name})
		}
	}
	return out
}

// Detect runs the built-in detectors for kinds on text and returns their spans sorted by start. Unknown kinds are
// ignored (see Supported).
func Detect(text string, kinds []string) []Span {
	out, _ := DetectContext(context.Background(), text, kinds, "")
	return out
}

// DetectContext is Detect for text at a gateway with this issuer (KelsoTokens; "" where it isn't known) that checks ctx before each detector and returns ctx's error, with no spans, once it
// is done: a caller must then treat the text as unscreened.
func DetectContext(ctx context.Context, text string, kinds []string, issuer string) ([]Span, error) {
	var out []Span
	for _, k := range kinds {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		switch k {
		case screen.KindSecret:
			out = append(out, Secrets(text)...)
		case screen.KindOTP:
			out = append(out, OTPs(text)...)
		case screen.KindAuthLink:
			out = append(out, AuthLinks(text)...)
		case screen.KindEmail:
			out = append(out, Emails(text)...)
		case screen.KindPhone:
			out = append(out, Phones(text)...)
		case screen.KindCard:
			out = append(out, Cards(text)...)
		case screen.KindIBAN:
			out = append(out, IBANs(text)...)
		case screen.KindIP:
			out = append(out, IPs(text)...)
		case screen.KindURLToken:
			out = append(out, URLTokens(text)...)
		case screen.KindKelsoToken:
			out = append(out, KelsoTokens(text, issuer)...)
		}
	}
	slices.SortStableFunc(out, func(a, b Span) int {
		if a.Start != b.Start {
			return a.Start - b.Start
		}
		return b.End - a.End
	})
	return out, nil
}

// Entropy returns the Shannon entropy of s in bits per byte.
func Entropy(s string) float64 {
	if s == "" {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	h := 0.0
	for _, c := range counts {
		if c > 0 {
			p := float64(c) / n
			h -= p * math.Log2(p)
		}
	}
	return h
}

// isWordByte reports ASCII letters and digits.
func isWordByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

func hasDigit(s string) bool { return strings.ContainsAny(s, "0123456789") }

func hasLetter(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
			return true
		}
	}
	return false
}
